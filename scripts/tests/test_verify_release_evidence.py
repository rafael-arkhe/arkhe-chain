"""Unit tests for scripts/verify_release_evidence.py and release evidence schemas."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import sys
import tempfile
import unittest
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import export_ledger_bundle as exporter  # noqa: E402
import release_governance_contract as rgc  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
ALT_COMMIT_SHA = "1111111111111111111111111111111111111111"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
VALID_WORKLOAD_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
ALT_WORKLOAD_ID = "f0e1d2c3b4a5968778695a4b3c2d1e0f0123456789abcdef0123456789abcdef"
VALID_TRUSTED_BASE_MANIFEST_SHA256 = (
    "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012"
)
ALT_TRUSTED_BASE_MANIFEST_SHA256 = (
    "c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234"
)
VALID_ATTESTATION_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
TEST_ED25519_SEED = bytes(range(1, 33))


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


def _make_cosign_dsse_bundle(name: str, digest: str) -> dict:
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


def _write_signed_bundle(directory: Path, filename: str, bundle: dict) -> Path:
    cosign_name = f"{filename}.sigstore.json"
    repl = bundle.get(ev.REPLICATION_BUNDLE_FIELD)
    if isinstance(repl, dict):
        repl_sig = repl.get("signature")
        if (
            isinstance(repl_sig, dict)
            and repl_sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3"
        ):
            repl_cosign_name = f"{filename}.replication.sigstore.json"
            repl_sig["cosign_bundle_path"] = repl_cosign_name
            (directory / repl_cosign_name).write_text(
                json.dumps(
                    _make_cosign_dsse_bundle(f"{filename}.replication", repl_sig["payload_sha256"])
                ),
                encoding="utf-8",
            )
            sig = bundle.get("signature")
            if isinstance(sig, dict):
                sig["payload_sha256"] = ev.compute_canonical_payload_sha256(bundle)
    sig = bundle.get("signature")
    if isinstance(sig, dict) and sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3":
        sig["cosign_bundle_path"] = cosign_name
        (directory / cosign_name).write_text(
            json.dumps(_make_cosign_dsse_bundle(filename, sig["payload_sha256"])),
            encoding="utf-8",
        )
    path = directory / filename
    path.write_text(json.dumps(bundle), encoding="utf-8")
    return path


def _make_independent_replication_bundle(**overrides) -> dict:
    base = {
        "replicator_org": "Independent Replication Lab",
        "coi_declaration_status": ev.REPLICATION_COI_NO_CONFLICT,
        "no_coi_attestation": True,
        "replicated_artifact_sha256": VALID_SHA256,
        "reproduction_report_sha256": VALID_ATTESTATION_DIGEST,
    }
    base.update(overrides)
    if "signature" in overrides:
        return base
    return _sign_bundle(
        base,
        signer_identity="replicator@independent-lab.org",
        cosign_bundle_path="replication.json.sigstore.json",
    )


def _make_acal_attestation(**overrides) -> dict:
    base = {
        "tau_floor": 0.85,
        "ablation_verdict": "PASS",
        "ablation_seed": 42,
        "ablation_report_sha256": VALID_SHA256,
        "epistemic_label": "DERIVADO",
    }
    base.update(overrides)
    return base


def _sign_bundle(
    payload: dict,
    *,
    signer_identity: str = "external-verifier@acme.example",
    scheme: str = "cosign-oidc-bundle-v0.3",
    cosign_bundle_path: str | None = "bundle.json.sigstore.json",
    ed25519_seed: bytes = TEST_ED25519_SEED,
    git_commit: str | None = None,
    workload_id: str = VALID_WORKLOAD_ID,
    trusted_base_manifest_sha256: str = VALID_TRUSTED_BASE_MANIFEST_SHA256,
) -> dict:
    bundle = dict(payload)
    digest = ev.compute_canonical_payload_sha256(bundle)
    resolved_commit = (
        git_commit
        if git_commit is not None
        else bundle.get("commit_sha") or bundle.get("target_commit_sha") or COMMIT_SHA
    )
    sig: dict = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": scheme,
        "payload_sha256": digest,
        "signer_identity": signer_identity,
        "signed_at_utc": "2026-12-12T12:00:00Z",
        "git_commit": resolved_commit,
        "workload_id": workload_id,
        "trusted_base_manifest_sha256": trusted_base_manifest_sha256,
    }
    if scheme == "cosign-oidc-bundle-v0.3":
        sig["oidc_issuer"] = "https://token.actions.githubusercontent.com"
        sig["certificate_identity"] = (
            "https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main"
        )
        if cosign_bundle_path is not None:
            sig["cosign_bundle_path"] = cosign_bundle_path
    else:
        sig["public_key_id"] = "acme-kms-key-01"
        _, sig["signature_hex"] = _ed25519_sign_digest(ed25519_seed, digest)
    bundle["signature"] = sig
    return bundle


def _make_tcb_manifest(gate_id: str, *, tau_classification: str = "DERIVADO") -> dict:
    return {
        "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
        "gate_id": gate_id,
        "source_hash": VALID_SHA256,
        "binary_hash": VALID_ATTESTATION_DIGEST,
        "proof_hash": VALID_SHA256,
        "compiler_version": "rustc 1.100.1",
        "trusted_keys": [
            {
                "key_id": "acme-kms-key-01",
                "algorithm": "ed25519",
                "public_key_sha256": VALID_SHA256,
            }
        ],
        "tau_classification": tau_classification,
    }


def _make_m1_payload(**overrides) -> dict:
    tau_cls = overrides.get("epistemic_label")
    if tau_cls not in ev.TAU_CLASSIFICATIONS:
        tau_cls = "DERIVADO"
    base = {
        "schema": ev.SCHEMA_M1,
        "authority": False,
        "gate": "M1",
        "release_tag": "arkhe-verify-v0.1.0-alpha.1",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "45625806852",
        "auditor": "Acme Security Labs (@ext-auditor)",
        "executed_at_utc": "2026-12-12T10:00:00Z",
        "os_arch": "Ubuntu 24.04 x86_64",
        "archive": "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip",
        "archive_sha256": VALID_SHA256,
        "report_path": "docs/evidence/2026-12-12-acme/GATE0-REPORT-acme.md",
        "report_sha256": VALID_SHA256,
        "verdicts_checked": 9,
        "verdicts_passed": 9,
        "sigstore_verified": True,
        "independence_confirmed": True,
        "clean_environment_confirmed": True,
        "no_private_secrets_confirmed": True,
        "packages_cognitive_modules": False,
        "prereg_manifest_ref": {
            "manifest_path": "docs/preregistration/m1-gate0-prereg.v1.json",
            "manifest_sha256": VALID_SHA256,
            "signed_at_utc": "2026-12-12T09:00:00Z",
            "signature_scheme": "cosign-oidc-bundle-v0.3",
        },
        "trusted_base_manifest": _make_tcb_manifest(ev.GATE_ID_M1, tau_classification=tau_cls),
    }
    base.update(overrides)
    return base


def _make_m4_payload(**overrides) -> dict:
    tau_cls = overrides.get("epistemic_label")
    if tau_cls not in ev.TAU_CLASSIFICATIONS:
        tau_cls = "DERIVADO"
    base = {
        "schema": ev.SCHEMA_M4,
        "authority": False,
        "gate": "M4",
        "invoice_id": "inv-2026-0001",
        "invoice_status": "issued",
        "collects_payment": True,
        "payer_organization": "Acme Corp",
        "payment_reference": "wire-2026-991",
        "settlement_adapter": "stripe-live",
        "settled_at_utc": "2026-12-12T11:00:00Z",
        "production_receipt_id": "prod-rcpt-8841",
        "production_receipt_overall": "PASS",
        "trust_root_purpose": "acme-production-v1",
        "reconcile_ok": True,
        "witness": "CFO Acme Corp",
        "prereg_manifest_ref": {
            "manifest_path": "docs/preregistration/m4-payment-prereg.v1.json",
            "manifest_sha256": VALID_SHA256,
            "signed_at_utc": "2026-12-12T10:00:00Z",
            "signature_scheme": "cosign-oidc-bundle-v0.3",
        },
        "trusted_base_manifest": _make_tcb_manifest(ev.GATE_ID_M4, tau_classification=tau_cls),
    }
    base.update(overrides)
    return base


def _make_salesforce_payload(**overrides) -> dict:
    base = {
        "schema": ev.SCHEMA_SALESFORCE,
        "authority": False,
        "gate": "salesforce_crm_bridge",
        "sandbox_org_id": "00D000000000062EAA",
        "is_sandbox": True,
        "salesforce_compilation_verified": True,
        "passed": True,
        "synthetic": False,
        "check_only": True,
        "test_level": "RunLocalTests",
        "apex_coverage_percent": 86.5,
        "executed_at_utc": "2026-12-12T11:30:00Z",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887766",
        "validation_artifact_sha256": VALID_SHA256,
    }
    base.update(overrides)
    return base


def _make_onprem_payload(**overrides) -> dict:
    base = {
        "schema": ev.SCHEMA_ONPREM,
        "authority": False,
        "gate": "onprem_production_profile",
        "profile_ref": ev.ONPREM_PROFILE_REF,
        "target_commit_sha": COMMIT_SHA,
        "target_host_id": "acme-prod-host-01",
        "rehearsals": {
            "ci_postgres_tests": {
                "passed": True,
                "zero_skips": True,
                "ci_run_id": "99887766",
                "executed_at_utc": "2026-12-12T08:00:00Z",
                "operator": "ops-lead@acme.org",
                "evidence_sha256": VALID_SHA256,
            },
            "kms_custody_external_signer": {
                "passed": True,
                "receipt_overall": "PASS",
                "zero_private_seeds": True,
                "trust_root_purpose": "acme-production-kms-v1",
                "executed_at_utc": "2026-12-12T08:15:00Z",
                "operator": "ops-lead@acme.org",
                "evidence_sha256": VALID_SHA256,
            },
            "secret_rotation_dry_run": {
                "passed": True,
                "postgres_password_rotated": True,
                "caller_token_rotated": True,
                "health_verified": True,
                "executed_at_utc": "2026-12-12T08:30:00Z",
                "operator": "ops-lead@acme.org",
                "evidence_sha256": VALID_SHA256,
            },
            "prometheus_alert_firing": {
                "passed": True,
                "rules_loaded": True,
                "test_alert_fired": True,
                "executed_at_utc": "2026-12-12T08:45:00Z",
                "operator": "ops-lead@acme.org",
                "evidence_sha256": VALID_SHA256,
            },
            "postgres_restore_rehearsal": {
                "passed": True,
                "ok": True,
                "duration_seconds": 142,
                "source_rows": 1200,
                "restored_rows": 1200,
                "executed_at_utc": "2026-12-12T09:00:00Z",
                "operator": "ops-lead@acme.org",
                "evidence_sha256": VALID_SHA256,
            },
            "meter_db_reconciliation": {
                "passed": True,
                "exit_code": 0,
                "ok": True,
                "executed_at_utc": "2026-12-12T09:15:00Z",
                "operator": "ops-lead@acme.org",
                "evidence_sha256": VALID_SHA256,
            },
        },
    }
    base.update(overrides)
    return base


def _make_windows_payload(**overrides) -> dict:
    base = {
        "schema": ev.SCHEMA_WINDOWS,
        "authority": False,
        "gate": "windows_signed_release",
        "release_tag": "intra-v0.2.0",
        "version": "0.2.0",
        "channel": "stable",
        "signing_provider": "azure-trusted-signing",
        "authenticode_verified": True,
        "cosign_attestation_verified": True,
        "synthetic": False,
        "sha256sums_sha256": VALID_SHA256,
        "msi_sha256": VALID_SHA256,
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887766",
        "executed_at_utc": "2026-12-12T11:45:00Z",
    }
    base.update(overrides)
    return base


def _make_podman_payload(**overrides) -> dict:
    base = {
        "schema": ev.SCHEMA_PODMAN,
        "authority": False,
        "gate": "podman_runtime_containment",
        "release_tag": "v0.1.0-rc.1",
        "ci_run_id": "99887767",
        "runner_os": "Ubuntu 24.04 x86_64",
        "podman_version": "5.2.0",
        "oci_runtime": "crun",
        "contract_ref": ev.PODMAN_CONTRACT_REF,
        "vectors_catalog_ref": ev.PODMAN_VECTORS_CATALOG_REF,
        "engine": "podman",
        "rootless": True,
        "runtime_verified": True,
        "synthetic": False,
        "vectors_total": 22,
        "vectors_passed": 22,
        "seccomp_profile_sha256": ev.PODMAN_PINNED_SECCOMP_SHA256,
        "cleanup_confirmed": True,
        "commit_sha": COMMIT_SHA,
        "executed_at_utc": "2026-12-12T11:50:00Z",
        "verification_report_sha256": VALID_SHA256,
        "target_sandbox_ood_evidence": {
            "sandbox_backend": "podman-rootless",
            "ood_fault_scenarios_passed": 6,
            "autonomous_recovery_verified": True,
            "fallback_disabled": True,
            "evidence_sha256": VALID_SHA256,
        },
    }
    base.update(overrides)
    return base


def _make_acal_payload(**overrides) -> dict:
    base = {
        "schema": ev.SCHEMA_ACAL,
        "authority": False,
        "gate": "acal_epistemic_qualification",
        "release_tag": "v0.1.0-rc.1",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887768",
        "benchmark_schema_version": ev.ACAL_BENCH_SCHEMA_VERSION,
        "tau_label": "DERIVADO",
        "criteria_tau_label": "DERIVADO",
        "runtime_hardware_attested": False,
        "runtime_attestation_sha256": None,
        "protocols_verified": ["gwt_hot", "attention_schema"],
        "lesion_hooks_verified": [
            "lesion_metacognition",
            "lesion_broadcast",
            "lesion_attention_schema",
            "lesion_process_self_model",
        ],
        "seed_count": 20,
        "welch_p_value_upper_bound": 0.001,
        "noop_negative_control_rejected": True,
        "self_eval_isolation_verified": True,
        "phenomenal_or_phi_claims_absent": True,
        "synthetic": False,
        "ablation_report_sha256": VALID_SHA256,
        "executed_at_utc": "2026-12-12T11:55:00Z",
        "independent_replication_bundle": _make_independent_replication_bundle(),
    }
    base.update(overrides)
    return base


def _make_aaca_payload(**overrides) -> dict:
    base = {
        "schema": ev.SCHEMA_AACA,
        "authority": False,
        "gate": "aaca_algorithmic_competence",
        "release_tag": "v0.1.0-rc.1",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887770",
        "synthetic": False,
        "algorithm_cards": [
            {
                "id": "A3",
                "family": "F1",
                "invariant_derivation": "Score equation X^T(y - p) = 0 derived from strict concavity.",
                "adversarial_test": {
                    "name": "test_perfect_separation_regularization",
                    "mechanism_removed": "l2_regularization_penalty",
                    "expected_failure": "Weight norm diverges without L2 penalty",
                },
                "impossibility_bound": {
                    "kind": "VC",
                    "statement": "VC dimension of linear separator in R^d is d + 1.",
                    "sample_complexity_condition": "n >= O((d + 1 + log(1/delta)) / eps^2)",
                },
                "problem_class": "binary_probabilistic_classification_linear_logits",
                "inductive_bias": "log_odds_affine_in_features_with_l2_shrinkage",
            }
        ],
        "gate_verdicts": {
            g: {
                "verdict": "PASS",
                "inferred_from_other_gate": False,
                "artifact_sha256": VALID_SHA256,
            }
            for g in ev.AACA_REQUIRED_GATES
        },
        "epistemic_state": "FORMALLY_VERIFIED",
        "formal_proof_sha256": VALID_SHA256,
        "executed_at_utc": "2026-12-20T12:00:00Z",
        "trusted_base_manifest": {
            "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
            "gate_id": ev.GATE_ID_AACA,
            "source_hash": VALID_SHA256,
            "binary_hash": VALID_SHA256,
            "proof_hash": VALID_SHA256,
            "compiler_version": "python-3.12.3+lean-4.12.0",
            "trusted_keys": [
                {
                    "key_id": "independent-aaca-auditor-key-01",
                    "algorithm": "cosign-oidc-ecdsa-p256",
                    "public_key_sha256": VALID_SHA256,
                }
            ],
            "tau_classification": "DERIVADO",
        },
    }
    base.update(overrides)
    return base


def populate_commercial_ga_bundles(ledger: Path, *, exclude: Iterable[str] = ()) -> dict[str, Path]:
    """Grava todos os 8 pacotes canônicos válidos de Commercial GA no ledger."""
    excluded = set(exclude)
    bundles = {
        "m1.json": _sign_bundle(_make_m1_payload(), signer_identity="auditor@acme.org"),
        "m4.json": _sign_bundle(_make_m4_payload(), signer_identity="cfo@acme.org"),
        "sf.json": _sign_bundle(_make_salesforce_payload(), signer_identity="ci@arkhe.org"),
        "onprem.json": _sign_bundle(_make_onprem_payload(), signer_identity="ops@acme.org"),
        "windows.json": _sign_bundle(_make_windows_payload(), signer_identity="ci@arkhe.org"),
        "podman.json": _sign_bundle(_make_podman_payload(), signer_identity="ops@acme.org"),
        "acal.json": _sign_bundle(_make_acal_payload(), signer_identity="ci@arkhe.org"),
        "aaca.json": _sign_bundle(
            _make_aaca_payload(), signer_identity="auditor@independent-lab.org"
        ),
    }
    written: dict[str, Path] = {}
    for filename, bundle in bundles.items():
        if filename in excluded:
            continue
        written[filename] = _write_signed_bundle(ledger, filename, bundle)
    return written


class VerifyReleaseEvidenceTests(unittest.TestCase):
    def test_all_release_evidence_json_schemas_are_valid_json(self) -> None:
        schema_dir = ROOT / "schemas" / "release-evidence"
        expected = {
            "gate0-report-check.v2.schema.json",
            "signature-envelope.v1.schema.json",
            "m1-third-party-audit.v1.schema.json",
            "m4-commercial-payment.v1.schema.json",
            "salesforce-sandbox-run.v1.schema.json",
            "onprem-rehearsals.v1.schema.json",
            "windows-signed-release.v1.schema.json",
            "podman-containment.v1.schema.json",
            "acal-epistemic-qualification.v1.schema.json",
            "aaca-algorithmic-competence.v1.schema.json",
            "political-economy-concentration.v1.schema.json",
            "political-economy-regime-observation.v1.schema.json",
            "political-economy-pol-g3.v1.schema.json",
            "trusted-base-manifest.v1.schema.json",
        }
        actual = {p.name for p in schema_dir.glob("*.json")}
        self.assertTrue(expected.issubset(actual), msg=f"Missing schemas: {expected - actual}")
        self.assertNotIn("podman-runtime-qualification.v1.schema.json", actual)
        self.assertNotIn("political-economy-regime.v1.schema.json", actual)
        for name in expected:
            data = json.loads((schema_dir / name).read_text(encoding="utf-8"))
            self.assertEqual(data["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_valid_bundles_pass_offline_verification(self) -> None:
        for builder in (
            _make_m1_payload,
            _make_m4_payload,
            _make_salesforce_payload,
            _make_onprem_payload,
            _make_windows_payload,
            _make_podman_payload,
            _make_acal_payload,
            _make_aaca_payload,
        ):
            bundle = _sign_bundle(builder(), signer_identity="auditor@acme.org")
            res = ev.verify_evidence_bundle(bundle)
            self.assertTrue(res["ok"], msg=res["errors"])

    def test_rejects_tampered_payload_digest(self) -> None:
        bundle = _sign_bundle(_make_m1_payload(), signer_identity="auditor@acme.org")
        bundle["os_arch"] = "Tampered OS"
        res = ev.verify_evidence_bundle(bundle)
        self.assertFalse(res["ok"])
        self.assertIn("EVIDENCE_PAYLOAD_SHA256_MISMATCH", res["error_codes"])

    def test_rejects_m1_author_self_audit(self) -> None:
        bundle = _sign_bundle(
            _make_m1_payload(auditor="rafael-arkhe"), signer_identity="auditor@acme.org"
        )
        res = ev.verify_evidence_bundle(bundle)
        self.assertFalse(res["ok"])
        self.assertIn("EVIDENCE_INDEPENDENCE_VIOLATION", res["error_codes"])

    def test_rejects_m4_draft_invoice_and_gate0_lab_trust_root(self) -> None:
        draft_bundle = _sign_bundle(
            _make_m4_payload(invoice_status="draft"), signer_identity="cfo@acme.org"
        )
        res1 = ev.verify_evidence_bundle(draft_bundle)
        self.assertFalse(res1["ok"])
        self.assertIn("EVIDENCE_DRAFT_INVOICE_FORBIDDEN", res1["error_codes"])

        lab_bundle = _sign_bundle(
            _make_m4_payload(trust_root_purpose="gate0-lab"), signer_identity="cfo@acme.org"
        )
        res2 = ev.verify_evidence_bundle(lab_bundle)
        self.assertFalse(res2["ok"])
        self.assertIn("EVIDENCE_INDEPENDENCE_VIOLATION", res2["error_codes"])

    def test_rejects_synthetic_salesforce_and_low_coverage(self) -> None:
        syn = _sign_bundle(
            _make_salesforce_payload(synthetic=True, apex_coverage_percent=60.0),
            signer_identity="ci@arkhe.org",
        )
        res = ev.verify_evidence_bundle(syn)
        self.assertFalse(res["ok"])
        self.assertIn("EVIDENCE_SYNTHETIC_FORBIDDEN", res["error_codes"])
        self.assertIn("EVIDENCE_SF_COVERAGE_INSUFFICIENT", res["error_codes"])

    def test_rejects_incomplete_or_slow_onprem_rehearsals(self) -> None:
        payload = _make_onprem_payload()
        del payload["rehearsals"]["prometheus_alert_firing"]
        payload["rehearsals"]["postgres_restore_rehearsal"]["duration_seconds"] = 901
        bundle = _sign_bundle(payload, signer_identity="ops@acme.org")
        res = ev.verify_evidence_bundle(bundle)
        self.assertFalse(res["ok"])
        self.assertIn("EVIDENCE_REHEARSAL_MISSING", res["error_codes"])
        self.assertIn("EVIDENCE_RESTORE_RTO_EXCEEDED", res["error_codes"])

    def test_verifies_offline_cosign_dsse_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            payload = _make_m1_payload()
            digest = ev.compute_canonical_payload_sha256(payload)
            statement = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "m1.json", "digest": {"sha256": digest}}],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {},
            }
            cosign_bundle = {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"certificate": {"rawBytes": ""}},
                "dsseEnvelope": {
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode(
                        "ascii"
                    ),
                    "signatures": [],
                },
            }
            (root / "m1.json.sigstore.json").write_text(json.dumps(cosign_bundle), encoding="utf-8")
            signed = _sign_bundle(
                payload,
                signer_identity="auditor@acme.org",
                cosign_bundle_path="m1.json.sigstore.json",
            )
            bundle_path = root / "m1.json"
            bundle_path.write_text(json.dumps(signed), encoding="utf-8")

            res = ev.verify_evidence_file(bundle_path)
            self.assertTrue(res["ok"], msg=res["errors"])

    def test_rejects_synthetic_windows_and_incomplete_podman_bundles(self) -> None:
        win_syn = _sign_bundle(
            _make_windows_payload(synthetic=True, authenticode_verified=False),
            signer_identity="ci@arkhe.org",
        )
        res_win = ev.verify_evidence_bundle(win_syn)
        self.assertFalse(res_win["ok"])
        self.assertIn("EVIDENCE_SYNTHETIC_FORBIDDEN", res_win["error_codes"])
        self.assertIn("EVIDENCE_WINDOWS_AUTHENTICODE_UNVERIFIED", res_win["error_codes"])

        pod_bad = _sign_bundle(
            _make_podman_payload(
                runtime_verified=False,
                vectors_passed=21,
                seccomp_profile_sha256="0" * 64,
                cleanup_confirmed=False,
            ),
            signer_identity="ops@acme.org",
        )
        res_pod = ev.verify_evidence_bundle(pod_bad)
        self.assertFalse(res_pod["ok"])
        self.assertIn("EVIDENCE_PODMAN_RUNTIME_UNVERIFIED", res_pod["error_codes"])
        self.assertIn("EVIDENCE_PODMAN_VECTORS_INCOMPLETE", res_pod["error_codes"])
        self.assertIn("EVIDENCE_PODMAN_SECCOMP_MISMATCH", res_pod["error_codes"])
        self.assertIn("EVIDENCE_PODMAN_CLEANUP_UNCONFIRMED", res_pod["error_codes"])

    def test_rejects_acal_hipotese_unattested_confirmado_and_incomplete_ablation(self) -> None:
        hip_bundle = _sign_bundle(
            _make_acal_payload(tau_label="HIPÓTESE", criteria_tau_label="HIPÓTESE"),
            signer_identity="ci@arkhe.org",
        )
        res_hip = ev.verify_evidence_bundle(hip_bundle)
        self.assertFalse(res_hip["ok"])
        self.assertIn("EVIDENCE_ACAL_HIPOTESE_FORBIDDEN", res_hip["error_codes"])

        unattested_confirmado = _sign_bundle(
            _make_acal_payload(tau_label="CONFIRMADO", runtime_hardware_attested=False),
            signer_identity="ci@arkhe.org",
        )
        res_unattested = ev.verify_evidence_bundle(unattested_confirmado)
        self.assertFalse(res_unattested["ok"])
        self.assertIn(
            "EVIDENCE_ACAL_UNATTESTED_CONFIRMADO_FORBIDDEN", res_unattested["error_codes"]
        )

        attested_confirmado = _sign_bundle(
            _make_acal_payload(
                tau_label="CONFIRMADO",
                criteria_tau_label="CONFIRMADO",
                runtime_hardware_attested=True,
                runtime_attestation_sha256=VALID_SHA256,
            ),
            signer_identity="ci@arkhe.org",
        )
        res_attested = ev.verify_evidence_bundle(attested_confirmado)
        self.assertTrue(res_attested["ok"], msg=res_attested["errors"])

        weak_ablation = _sign_bundle(
            _make_acal_payload(
                protocols_verified=["gwt_hot"],
                lesion_hooks_verified=["lesion_metacognition"],
                seed_count=19,
                welch_p_value_upper_bound=0.05,
                noop_negative_control_rejected=False,
                self_eval_isolation_verified=False,
                phenomenal_or_phi_claims_absent=False,
                synthetic=True,
            ),
            signer_identity="ci@arkhe.org",
        )
        res_weak = ev.verify_evidence_bundle(weak_ablation)
        self.assertFalse(res_weak["ok"])
        for expected_code in (
            "EVIDENCE_ACAL_PROTOCOLS_INCOMPLETE",
            "EVIDENCE_ACAL_LESION_HOOKS_INCOMPLETE",
            "EVIDENCE_ACAL_SEEDS_INSUFFICIENT",
            "EVIDENCE_ACAL_WELCH_P_INVALID",
            "EVIDENCE_ACAL_NOOP_CONTROL_REQUIRED",
            "EVIDENCE_ACAL_ISOLATION_UNVERIFIED",
            "EVIDENCE_ACAL_PHENOMENAL_CLAIMS_FORBIDDEN",
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
        ):
            self.assertIn(expected_code, res_weak["error_codes"])

    def test_commercial_ga_fails_without_acal_epistemic_qualification_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)

            populate_commercial_ga_bundles(ledger, exclude=("acal.json",))

            missing_acal = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertFalse(missing_acal["eligible_for_release"])
            self.assertEqual(missing_acal["missing_gates"], ["acal_epistemic_qualification"])
            self.assertIn(
                "RELEASE_GATE_MISSING_ACAL_EPISTEMIC_QUALIFICATION",
                missing_acal["error_codes"],
            )

            _write_signed_bundle(
                ledger,
                "acal.json",
                _sign_bundle(_make_acal_payload(), signer_identity="ci@arkhe.org"),
            )
            with_acal = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertTrue(with_acal["eligible_for_release"], msg=with_acal)
            self.assertEqual(with_acal["missing_gates"], [])

    def test_release_train_blocks_when_any_gate_missing_and_passes_when_all_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)

            # Empty ledger must fail closed for both tiers
            tp_empty = ev.evaluate_release_train(
                root, release_tag="v0.1.0-alpha.1", tier=ev.TIER_TECHNICAL_PREVIEW
            )
            self.assertFalse(tp_empty["eligible_for_release"])
            self.assertEqual(set(tp_empty["missing_gates"]), {"M1"})

            ga_empty = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertFalse(ga_empty["eligible_for_release"])
            self.assertEqual(
                set(ga_empty["missing_gates"]),
                {
                    "M1",
                    "M4",
                    "salesforce_crm_bridge",
                    "onprem_production_profile",
                    "windows_signed_release",
                    "podman_runtime_containment",
                    "acal_epistemic_qualification",
                    "aaca_algorithmic_competence",
                },
            )

            # Adding M1 unlocks technical_preview while commercial_ga stays blocked
            _write_signed_bundle(
                ledger,
                "m1.json",
                _sign_bundle(_make_m1_payload(), signer_identity="auditor@acme.org"),
            )
            tp_ready = ev.evaluate_release_train(
                root, release_tag="v0.1.0-alpha.1", tier=ev.TIER_TECHNICAL_PREVIEW
            )
            self.assertTrue(tp_ready["eligible_for_release"], msg=tp_ready)
            self.assertEqual(tp_ready["missing_gates"], [])

            # Adding Windows attestation still keeps commercial_ga blocked
            _write_signed_bundle(
                ledger,
                "windows.json",
                _sign_bundle(_make_windows_payload(), signer_identity="ci@arkhe.org"),
            )
            ga_still_blocked = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertFalse(ga_still_blocked["eligible_for_release"])
            self.assertEqual(
                set(ga_still_blocked["missing_gates"]),
                {
                    "M4",
                    "salesforce_crm_bridge",
                    "onprem_production_profile",
                    "podman_runtime_containment",
                    "acal_epistemic_qualification",
                    "aaca_algorithmic_competence",
                },
            )

            # Populate M4, Salesforce, On-Prem — commercial_ga still blocked without Podman 22-vector bundle
            _write_signed_bundle(
                ledger,
                "m4.json",
                _sign_bundle(_make_m4_payload(), signer_identity="cfo@acme.org"),
            )
            _write_signed_bundle(
                ledger,
                "sf.json",
                _sign_bundle(_make_salesforce_payload(), signer_identity="ci@arkhe.org"),
            )
            _write_signed_bundle(
                ledger,
                "onprem.json",
                _sign_bundle(_make_onprem_payload(), signer_identity="ops@acme.org"),
            )
            ga_missing_podman = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertFalse(ga_missing_podman["eligible_for_release"])
            self.assertEqual(
                set(ga_missing_podman["missing_gates"]),
                {
                    "podman_runtime_containment",
                    "acal_epistemic_qualification",
                    "aaca_algorithmic_competence",
                },
            )

            # Populate Podman 22-vector, ACAL, and AACA bundles — commercial_ga passes!
            _write_signed_bundle(
                ledger,
                "podman.json",
                _sign_bundle(_make_podman_payload(), signer_identity="ops@acme.org"),
            )
            _write_signed_bundle(
                ledger,
                "acal.json",
                _sign_bundle(_make_acal_payload(), signer_identity="ci@arkhe.org"),
            )
            _write_signed_bundle(
                ledger,
                "aaca.json",
                _sign_bundle(
                    _make_aaca_payload(),
                    signer_identity="auditor@independent-lab.org",
                ),
            )
            full_eval = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertTrue(full_eval["eligible_for_release"], msg=full_eval)
            self.assertEqual(full_eval["missing_gates"], [])
            self.assertEqual(full_eval["invalid_bundle_count"], 0)

    def test_commercial_ga_passes_with_all_six_canonical_bundles(self) -> None:
        self.assertEqual(ev.TIER_REQUIRED_GATES[ev.TIER_COMMERCIAL_GA], ev.COMMERCIAL_GA_GATES)
        self.assertEqual(ev.REQUIRED_RELEASE_GATES, ev.COMMERCIAL_GA_GATES)
        self.assertIn("podman_runtime_containment", ev.REQUIRED_RELEASE_GATES)
        self.assertNotIn("podman_runtime_qualification", ev.REQUIRED_RELEASE_GATES)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)

            populate_commercial_ga_bundles(ledger)

            default_eval = ev.evaluate_release_train(root, release_tag="v0.1.0-rc.1")
            self.assertTrue(default_eval["eligible_for_release"], msg=default_eval)
            self.assertTrue(default_eval["tiers"]["commercial_ga"]["eligible"], msg=default_eval)
            self.assertEqual(default_eval["missing_gates"], [])
            self.assertEqual(default_eval["error_codes"], [])
            self.assertEqual(default_eval["invalid_bundle_count"], 0)

            ga_eval = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertTrue(ga_eval["eligible_for_release"], msg=ga_eval)
            self.assertTrue(ga_eval["tiers"]["commercial_ga"]["eligible"], msg=ga_eval)
            self.assertEqual(ga_eval["missing_gates"], [])
            self.assertEqual(ga_eval["error_codes"], [])
            self.assertEqual(ga_eval["invalid_bundle_count"], 0)

    def test_m1_m4_rejects_unattested_confirmado_or_missing_acal_tau(self) -> None:
        # 0. Verify both M1 and M4 JSON schemas declare the ACAL attestation contract
        schema_dir = ROOT / "schemas" / "release-evidence"
        for schema_name in (
            "m1-third-party-audit.v1.schema.json",
            "m4-commercial-payment.v1.schema.json",
        ):
            schema = json.loads((schema_dir / schema_name).read_text(encoding="utf-8"))
            self.assertIn("packages_cognitive_modules", schema["properties"], msg=schema_name)
            self.assertIn("epistemic_label", schema["properties"], msg=schema_name)
            acal_prop = schema["properties"]["acal_epistemic_attestation"]
            self.assertEqual(acal_prop["additionalProperties"], False)
            self.assertTrue(
                {
                    "tau_floor",
                    "ablation_verdict",
                    "ablation_seed",
                    "ablation_report_sha256",
                    "epistemic_label",
                }.issubset(set(acal_prop["required"])),
                msg=schema_name,
            )
            self.assertIn("attestation_digest", acal_prop["properties"])

        for label, builder, signer in (
            ("M1", _make_m1_payload, "auditor@acme.org"),
            ("M4", _make_m4_payload, "cfo@acme.org"),
        ):
            # Positive 1: cognitive release with DERIVADO + valid tau/ablation passes
            valid_derivado = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    acal_epistemic_attestation=_make_acal_attestation(epistemic_label="DERIVADO"),
                    independent_replication_bundle=_make_independent_replication_bundle(),
                ),
                signer_identity=signer,
            )
            res_ok = ev.verify_evidence_bundle(valid_derivado)
            self.assertTrue(res_ok["ok"], msg=f"{label} DERIVADO failed: {res_ok['errors']}")

            # Positive 2: cognitive release with CONFIRMADO + attestation_digest passes
            valid_confirmado = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    epistemic_label="CONFIRMADO",
                    acal_epistemic_attestation=_make_acal_attestation(
                        epistemic_label="CONFIRMADO",
                        attestation_digest=VALID_ATTESTATION_DIGEST,
                    ),
                    independent_replication_bundle=_make_independent_replication_bundle(),
                ),
                signer_identity=signer,
            )
            res_conf_ok = ev.verify_evidence_bundle(valid_confirmado)
            self.assertTrue(
                res_conf_ok["ok"],
                msg=f"{label} attested CONFIRMADO failed: {res_conf_ok['errors']}",
            )

            # Negative 1: packages_cognitive_modules=True without acal_epistemic_attestation fails
            missing_acal = _sign_bundle(
                builder(packages_cognitive_modules=True),
                signer_identity=signer,
            )
            res_missing = ev.verify_evidence_bundle(missing_acal)
            self.assertFalse(res_missing["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_ATTESTATION_MISSING", res_missing["error_codes"])

            # Negative 2: top-level CONFIRMADO without acal_epistemic_attestation fails closed
            unattested_top = _sign_bundle(
                builder(epistemic_label="CONFIRMADO"),
                signer_identity=signer,
            )
            res_top = ev.verify_evidence_bundle(unattested_top)
            self.assertFalse(res_top["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_CONFIRMADO_UNATTESTED", res_top["error_codes"])

            # Negative 3: CONFIRMADO inside acal_epistemic_attestation without attestation_digest fails
            unattested_inner = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    acal_epistemic_attestation=_make_acal_attestation(epistemic_label="CONFIRMADO"),
                ),
                signer_identity=signer,
            )
            res_inner = ev.verify_evidence_bundle(unattested_inner)
            self.assertFalse(res_inner["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_CONFIRMADO_UNATTESTED", res_inner["error_codes"])

            # Negative 4: CONFIRMADO with all-zero attestation_digest placeholder fails closed
            zero_digest = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    acal_epistemic_attestation=_make_acal_attestation(
                        epistemic_label="CONFIRMADO",
                        attestation_digest="0" * 64,
                    ),
                ),
                signer_identity=signer,
            )
            res_zero = ev.verify_evidence_bundle(zero_digest)
            self.assertFalse(res_zero["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_CONFIRMADO_UNATTESTED", res_zero["error_codes"])

            # Negative 5: missing/invalid tau_floor, HIPÓTESE label, bad ablation seed/verdict/sha
            bad_tau_and_ablation = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    acal_epistemic_attestation={
                        "tau_floor": 0.0,
                        "ablation_verdict": "FAIL",
                        "ablation_seed": -1,
                        "ablation_report_sha256": "0" * 64,
                        "epistemic_label": "HIPÓTESE",
                    },
                ),
                signer_identity=signer,
            )
            res_bad = ev.verify_evidence_bundle(bad_tau_and_ablation)
            self.assertFalse(res_bad["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_TAU_FLOOR_INVALID", res_bad["error_codes"])
            self.assertIn("EVIDENCE_ACAL_ABLATION_VERDICT_INVALID", res_bad["error_codes"])
            self.assertIn("EVIDENCE_ACAL_ABLATION_SEED_INVALID", res_bad["error_codes"])
            self.assertIn("EVIDENCE_ACAL_ABLATION_SHA256_INVALID", res_bad["error_codes"])
            self.assertIn("EVIDENCE_ACAL_EPISTEMIC_LABEL_FORBIDDEN", res_bad["error_codes"])

            # Negative 6: boolean tau_floor is rejected (bool is a subclass of int in Python)
            bool_tau = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    acal_epistemic_attestation=_make_acal_attestation(tau_floor=True),
                ),
                signer_identity=signer,
            )
            res_bool_tau = ev.verify_evidence_bundle(bool_tau)
            self.assertFalse(res_bool_tau["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_TAU_FLOOR_INVALID", res_bool_tau["error_codes"])

            # Negative 7: mismatched top-level vs attestation epistemic_label is rejected
            mismatch_label = _sign_bundle(
                builder(
                    packages_cognitive_modules=True,
                    epistemic_label="REPORTADO",
                    acal_epistemic_attestation=_make_acal_attestation(epistemic_label="DERIVADO"),
                ),
                signer_identity=signer,
            )
            res_mismatch = ev.verify_evidence_bundle(mismatch_label)
            self.assertFalse(res_mismatch["ok"], msg=label)
            self.assertIn("EVIDENCE_ACAL_EPISTEMIC_LABEL_MISMATCH", res_mismatch["error_codes"])

        # End-to-end release-train evaluation blocks when cognitive M1 bundle lacks ACAL attestation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)
            _write_signed_bundle(
                ledger,
                "m1.json",
                _sign_bundle(
                    _make_m1_payload(packages_cognitive_modules=True),
                    signer_identity="auditor@acme.org",
                ),
            )
            tp_blocked = ev.evaluate_release_train(
                root, release_tag="v0.2.0-alpha.1", tier=ev.TIER_TECHNICAL_PREVIEW
            )
            self.assertFalse(tp_blocked["eligible_for_release"])
            self.assertIn("M1", tp_blocked["missing_gates"])
            self.assertIn("EVIDENCE_ACAL_ATTESTATION_MISSING", tp_blocked["error_codes"])

    def test_acal_qualification_rejects_zero_signature_and_zero_digests(self) -> None:
        # 1. Valid real Ed25519 signature over payload_sha256 passes when trusted key is provided
        valid_payload = _make_acal_payload(
            tau_label="CONFIRMADO",
            criteria_tau_label="CONFIRMADO",
            runtime_hardware_attested=True,
            runtime_attestation_sha256=VALID_SHA256,
        )
        valid_digest = ev.compute_canonical_payload_sha256(valid_payload)
        pubkey_hex, _ = _ed25519_sign_digest(TEST_ED25519_SEED, valid_digest)
        trusted_pubkeys = {"acme-kms-key-01": pubkey_hex}

        valid_ed25519 = _sign_bundle(
            valid_payload,
            signer_identity="auditor@acme.org",
            scheme="ed25519-detached-v1",
        )
        res_valid = ev.verify_evidence_bundle(valid_ed25519, trusted_pubkeys=trusted_pubkeys)
        self.assertTrue(res_valid["ok"], msg=res_valid["errors"])

        # 2. All-zero Ed25519 signature + ZERO_SHA256 digests + non-independent signer are rejected
        forged_payload = _make_acal_payload(
            tau_label="CONFIRMADO",
            criteria_tau_label="CONFIRMADO",
            runtime_hardware_attested=True,
            runtime_attestation_sha256=ev.ZERO_SHA256,
            ablation_report_sha256=ev.ZERO_SHA256,
        )
        forged_bundle = _sign_bundle(
            forged_payload,
            signer_identity="rafael-arkhe",
            scheme="ed25519-detached-v1",
        )
        forged_bundle["signature"]["signature_hex"] = "0" * 128
        res_forged = ev.verify_evidence_bundle(forged_bundle, trusted_pubkeys=trusted_pubkeys)
        self.assertFalse(res_forged["ok"])
        self.assertIn(ev.EVIDENCE_SIGNATURE_CRYPTO_INVALID, res_forged["error_codes"])
        self.assertIn(ev.EVIDENCE_ZERO_SHA256_FORBIDDEN, res_forged["error_codes"])
        self.assertIn("EVIDENCE_INDEPENDENCE_VIOLATION", res_forged["error_codes"])
        self.assertIn("EVIDENCE_ACAL_UNATTESTED_CONFIRMADO_FORBIDDEN", res_forged["error_codes"])

        # 3. Real-looking non-zero hex that is NOT a valid Ed25519 signature also fails closed
        fake_sig_bundle = _sign_bundle(
            valid_payload,
            signer_identity="auditor@acme.org",
            scheme="ed25519-detached-v1",
        )
        fake_sig_bundle["signature"]["signature_hex"] = "ab" * 64
        res_fake = ev.verify_evidence_bundle(fake_sig_bundle, trusted_pubkeys=trusted_pubkeys)
        self.assertFalse(res_fake["ok"])
        self.assertIn(ev.EVIDENCE_SIGNATURE_CRYPTO_INVALID, res_fake["error_codes"])

        # 4. Valid Ed25519 signature without trusted_pubkeys fails closed
        res_untrusted = ev.verify_evidence_bundle(valid_ed25519)
        self.assertFalse(res_untrusted["ok"])
        self.assertIn(ev.EVIDENCE_SIGNATURE_CRYPTO_INVALID, res_untrusted["error_codes"])

        # 5. cosign-oidc-bundle-v0.3 without cosign_bundle_path fails closed
        missing_cosign = _sign_bundle(
            _make_acal_payload(),
            signer_identity="auditor@acme.org",
            scheme="cosign-oidc-bundle-v0.3",
            cosign_bundle_path=None,
        )
        res_no_cosign = ev.verify_evidence_bundle(missing_cosign)
        self.assertFalse(res_no_cosign["ok"])
        self.assertIn("EVIDENCE_COSIGN_BUNDLE_PATH_INVALID", res_no_cosign["error_codes"])

    def test_m1_rejects_omitted_cognitive_flag_and_subfloor_tau(self) -> None:
        # 1. Omitting packages_cognitive_modules on M1 fails closed
        omitted_payload = _make_m1_payload()
        del omitted_payload["packages_cognitive_modules"]
        omitted_bundle = _sign_bundle(omitted_payload, signer_identity="auditor@acme.org")
        res_omitted = ev.verify_evidence_bundle(omitted_bundle)
        self.assertFalse(res_omitted["ok"])
        self.assertIn(ev.EVIDENCE_ACAL_COGNITIVE_FLAG_MISSING, res_omitted["error_codes"])

        # 2. Subfloor tau_floor (< 0.05) and non-finite tau_floor are rejected
        for bad_tau in (0.0, 0.01, 0.0499, float("nan"), float("inf"), float("-inf")):
            if math.isfinite(bad_tau):
                subfloor_bundle = _sign_bundle(
                    _make_m1_payload(
                        packages_cognitive_modules=True,
                        acal_epistemic_attestation=_make_acal_attestation(tau_floor=bad_tau),
                    ),
                    signer_identity="auditor@acme.org",
                )
            else:
                subfloor_bundle = _sign_bundle(
                    _make_m1_payload(
                        packages_cognitive_modules=True,
                        acal_epistemic_attestation=_make_acal_attestation(tau_floor=0.05),
                    ),
                    signer_identity="auditor@acme.org",
                )
                subfloor_bundle["acal_epistemic_attestation"]["tau_floor"] = bad_tau
            res_subfloor = ev.verify_evidence_bundle(subfloor_bundle)
            self.assertFalse(res_subfloor["ok"], msg=f"Expected tau_floor={bad_tau!r} to fail")
            self.assertIn(
                ev.EVIDENCE_ACAL_TAU_FLOOR_INVALID,
                res_subfloor["error_codes"],
                msg=f"tau_floor={bad_tau!r}",
            )

        # 3. Exact boundary tau_floor=0.05 passes
        boundary_bundle = _sign_bundle(
            _make_m1_payload(
                packages_cognitive_modules=True,
                acal_epistemic_attestation=_make_acal_attestation(tau_floor=0.05),
                independent_replication_bundle=_make_independent_replication_bundle(),
            ),
            signer_identity="auditor@acme.org",
        )
        res_boundary = ev.verify_evidence_bundle(boundary_bundle)
        self.assertTrue(res_boundary["ok"], msg=res_boundary["errors"])

    def test_verifiers_ast_and_sys_modules_tcb_isolation(self) -> None:
        import ast
        from types import ModuleType
        from unittest import mock

        verifier_files = (
            ROOT / "scripts" / "verify_release_evidence.py",
            ROOT / "integrations" / "arkhe-python-runtime" / "src" / "arkhe_verify" / "__init__.py",
            ROOT / "python" / "arkhe-attestation" / "src" / "arkhe_attestation" / "gate.py",
        )
        for path in verifier_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
            leaked = [
                mod
                for mod in sorted(imported)
                if any(
                    mod == prefix or mod.startswith(f"{prefix}.")
                    for prefix in ev.FORBIDDEN_PRODUCER_MODULE_PREFIXES
                )
                or (
                    (mod == "agi_core" or mod.startswith("agi_core."))
                    and mod not in ev.ALLOWED_AGI_CORE_MODULES
                )
            ]
            self.assertEqual(leaked, [], msg=f"Forbidden producer imports in {path}: {leaked}")

        for forbidden_mod in ("arkhe_runtime", "arkhe", "agi_core.copilot", "agi_n1_copilot"):
            with mock.patch.dict(sys.modules, {forbidden_mod: ModuleType(forbidden_mod)}):
                with self.assertRaisesRegex(AssertionError, ev.EVIDENCE_TCB_ISOLATION_VIOLATION):
                    ev.verify_evidence_bundle(_sign_bundle(_make_m1_payload()))

    def test_rejects_observational_telemetry_payload_as_signed_proof_or_confirmado(self) -> None:
        # 1. Explicit observational telemetry marker must be rejected even on signed bundle
        telemetry_bundle = _sign_bundle(
            _make_m1_payload(evidence_kind="observational_telemetry"),
            signer_identity="auditor@acme.org",
        )
        res_kind = ev.verify_evidence_bundle(telemetry_bundle)
        self.assertFalse(res_kind["ok"])
        self.assertIn(ev.EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN, res_kind["error_codes"])

        # 2. telemetry_only=True must be rejected fail-closed
        telemetry_only_bundle = _sign_bundle(
            _make_m1_payload(telemetry_only=True),
            signer_identity="auditor@acme.org",
        )
        res_flag = ev.verify_evidence_bundle(telemetry_only_bundle)
        self.assertFalse(res_flag["ok"])
        self.assertIn(ev.EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN, res_flag["error_codes"])

        # 3. Unsigned observational telemetry claiming CONFIRMADO fails closed with both barriers
        unsigned_telemetry_confirmado = {
            "schema": ev.SCHEMA_M1,
            "authority": False,
            "gate": "M1",
            "evidence_kind": "telemetry",
            "epistemic_label": "CONFIRMADO",
            "packages_cognitive_modules": True,
        }
        res_unsigned = ev.verify_evidence_bundle(unsigned_telemetry_confirmado)
        self.assertFalse(res_unsigned["ok"])
        self.assertIn(ev.EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN, res_unsigned["error_codes"])
        self.assertIn("EVIDENCE_ACAL_CONFIRMADO_UNATTESTED", res_unsigned["error_codes"])

        # 4. SignedAttestationGate.verify_receipt rejects observational telemetry fail-closed
        att_src = str(ROOT / "python" / "arkhe-attestation" / "src")
        if att_src not in sys.path:
            sys.path.insert(0, att_src)
        from arkhe_attestation.gate import SignedAttestationGate

        gate = object.__new__(SignedAttestationGate)
        gate.public_key = b"\x01" * 32
        self.assertFalse(
            gate.verify_receipt(
                tool="simulate",
                intent_type="Simulate",
                arguments_json="{}",
                request_id="req-telemetry",
                receipt={
                    "decision": "Allow",
                    "evidence_kind": "observational_telemetry",
                    "epistemic_label": "CONFIRMADO",
                    "signature_hex": "00" * 64,
                    "public_key_hex": "01" * 32,
                },
            )
        )

    def test_signature_envelope_schema_requires_commit_workload_and_trusted_base(self) -> None:
        schema_path = ROOT / "schemas" / "release-evidence" / "signature-envelope.v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        for field in ev.REQUIRED_ENVELOPE_PROVENANCE_FIELDS:
            self.assertIn(field, schema["required"])
            self.assertIn(field, schema["properties"])
        self.assertEqual(schema["properties"]["git_commit"]["pattern"], "^[0-9a-f]{40}$")
        self.assertEqual(schema["properties"]["workload_id"]["pattern"], "^[0-9a-f]{64}$")
        self.assertEqual(
            schema["properties"]["trusted_base_manifest_sha256"]["pattern"], "^[0-9a-f]{64}$"
        )

    def test_decode_strict_hex_contract(self) -> None:
        self.assertEqual(rgc.decode_strict_hex("01abef"), b"\x01\xab\xef")
        self.assertEqual(
            rgc.decode_strict_hex("01ABEF", require_lowercase=False),
            b"\x01\xab\xef",
        )
        self.assertEqual(rgc.decode_strict_hex("", allow_empty=True), b"")
        self.assertEqual(rgc.decode_strict_hex("aa" * 32, expected_bytes=32), b"\xaa" * 32)

        invalid_cases: list[tuple[str, object, dict[str, object]]] = [
            ("whitespace_interno_espaco", "aa bb", {}),
            ("whitespace_interno_tab_newline", "aa\t\nbb", {}),
            ("somente_espacos", "    ", {}),
            ("somente_espacos_allow_empty", "    ", {"allow_empty": True}),
            ("vazio_sem_allow_empty", "", {}),
            ("maiusculas_por_padrao", "AABB", {}),
            ("comprimento_impar", "abc", {}),
            ("tamanho_bytes_divergente", "aabb", {"expected_bytes": 4}),
            ("tipo_nao_string", b"\xaa\xbb", {}),
            ("prefixo_0x", "0xaabb", {}),
        ]
        for label, raw_value, kwargs in invalid_cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    rgc.decode_strict_hex(raw_value, **kwargs)  # type: ignore[arg-type]

    def test_prereg_manifest_ref_rejects_whitespace_padded_signature_hex(self) -> None:
        bad_signatures = [
            ("spaces_128", "aa" + (" " * 124) + "bb"),
            ("tabs_newlines_128", "aa" + ("\t\n" * 62) + "bb"),
        ]
        for label, bad_sig in bad_signatures:
            with self.subTest(case=label):
                payload = _make_m1_payload()
                payload["prereg_manifest_ref"]["signature_hex"] = bad_sig
                errors: list[dict] = []
                ev.validate_prereg_manifest_ref(
                    payload, execution_timestamp_field="executed_at_utc", errors=errors
                )
                codes = [err["code"] for err in errors]
                self.assertIn(
                    ev.EVIDENCE_PREREG_SIGNATURE_MISSING,
                    codes,
                    msg=f"Esperada rejeição fail-closed para signature_hex={bad_sig!r}",
                )

    def test_verify_ed25519_envelope_rejects_whitespace_in_signature_and_trusted_pubkeys(
        self,
    ) -> None:
        payload = _make_m1_payload()
        signed = _sign_bundle(
            payload,
            signer_identity="auditor@acme.org",
            scheme="ed25519-detached-v1",
        )
        valid_sig = signed["signature"]
        payload_sha256 = valid_sig["payload_sha256"]
        valid_pubkey_hex, _ = _ed25519_sign_digest(TEST_ED25519_SEED, payload_sha256)
        trusted = {"acme-kms-key-01": valid_pubkey_hex}

        # Sanidade: envelope válido passa antes da mutação.
        ok_baseline, reason_baseline = ev.verify_ed25519_envelope(
            valid_sig, payload_sha256, trusted
        )
        self.assertTrue(ok_baseline, msg=reason_baseline)

        bad_sig_cases = [
            ("spaces_128", "aa" + (" " * 124) + "bb"),
            ("tabs_newlines_128", "aa" + ("\t\n" * 62) + "bb"),
            (
                "embedded_space",
                valid_sig["signature_hex"][:64] + " " + valid_sig["signature_hex"][64:],
            ),
            (
                "embedded_tab_newline",
                valid_sig["signature_hex"][:32] + "\t\n" + valid_sig["signature_hex"][32:],
            ),
        ]
        for label, bad_sig_hex in bad_sig_cases:
            with self.subTest(signature_case=label):
                mutated_sig = dict(valid_sig)
                mutated_sig["signature_hex"] = bad_sig_hex
                ok, reason = ev.verify_ed25519_envelope(mutated_sig, payload_sha256, trusted)
                self.assertFalse(ok)
                self.assertIn(
                    "hex",
                    (reason or "").lower(),
                    msg=f"signature_hex com whitespace deveria falhar na decodificação hex, obtido: {reason!r}",
                )

        bad_pubkey_cases = [
            ("internal_space", valid_pubkey_hex[:32] + " " + valid_pubkey_hex[32:]),
            ("internal_tab_newline", valid_pubkey_hex[:16] + "\t\n" + valid_pubkey_hex[16:]),
            ("leading_trailing_space", f" {valid_pubkey_hex} "),
            ("uppercase", valid_pubkey_hex.upper()),
        ]
        for label, bad_pubkey in bad_pubkey_cases:
            with self.subTest(pubkey_case=label):
                ok, reason = ev.verify_ed25519_envelope(
                    valid_sig, payload_sha256, {"acme-kms-key-01": bad_pubkey}
                )
                self.assertFalse(
                    ok,
                    msg=f"trusted_pubkeys com {label} deveria ser rejeitado fail-closed",
                )
                self.assertIsNotNone(reason)

    def test_export_ledger_bundle_binds_git_commit_workload_id_and_trusted_base_manifest(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sf_val = root / "validation.json"
            sf_val.write_text(
                json.dumps(
                    {
                        "sandbox_org_id": "00D000000000062EAA",
                        "check_only": True,
                        "assessment": {
                            "is_sandbox": True,
                            "salesforce_compilation_verified": True,
                            "passed": True,
                            "synthetic": False,
                            "test_level": "RunLocalTests",
                            "apex_coverage_percent": 90.0,
                        },
                    }
                ),
                encoding="utf-8",
            )
            sums = root / "SHA256SUMS.json"
            sums.write_text('{"files": []}\n', encoding="utf-8")
            pod_rep = root / "podman-report.json"
            pod_rep.write_text(
                json.dumps(
                    {
                        "engine": "podman",
                        "rootless": True,
                        "runtime_verified": True,
                        "synthetic": False,
                        "vectors": [{"id": f"v-{i}", "status": "PASS"} for i in range(22)],
                        "seccomp": {"actual_sha256": ev.PODMAN_PINNED_SECCOMP_SHA256},
                        "teardown": {"clean": True},
                        "target_sandbox_ood_evidence": {
                            "sandbox_backend": "podman-rootless",
                            "ood_fault_scenarios_passed": 6,
                            "autonomous_recovery_verified": True,
                            "fallback_disabled": True,
                            "evidence_sha256": VALID_SHA256,
                        },
                    }
                ),
                encoding="utf-8",
            )

            sf_bundle = exporter.export_salesforce_bundle(
                validation_json_path=sf_val,
                commit_sha=COMMIT_SHA,
                workload_id=VALID_WORKLOAD_ID,
                trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                ci_run_id="99887766",
                signer_identity="github-actions@arkhe-chain",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                cosign_bundle_path="sf.json.sigstore.json",
                executed_at_utc="2026-12-13T09:00:00Z",
            )
            win_bundle = exporter.export_windows_bundle(
                sha256sums_path=sums,
                release_tag="intra-v0.2.0",
                version="0.2.0",
                channel="stable",
                signing_provider="azure-trusted-signing",
                commit_sha=COMMIT_SHA,
                workload_id=VALID_WORKLOAD_ID,
                trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                ci_run_id="99887767",
                signer_identity="github-actions@arkhe-chain",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/windows-release.yml@refs/tags/intra-v0.2.0",
                cosign_bundle_path="win.json.sigstore.json",
                executed_at_utc="2026-12-13T09:05:00Z",
            )
            pod_bundle = exporter.export_podman_bundle(
                report_json_path=pod_rep,
                commit_sha=COMMIT_SHA,
                workload_id=VALID_WORKLOAD_ID,
                trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                host_os_arch="Ubuntu 24.04 x86_64",
                signer_identity="ops@acme.org",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/qual/.github/workflows/podman.yml@refs/heads/main",
                cosign_bundle_path="pod.json.sigstore.json",
                executed_at_utc="2026-12-13T09:10:00Z",
            )

            # 1. All exported bundles bind git_commit, workload_id, and trusted_base_manifest_sha256
            for label, exported in (
                ("salesforce", sf_bundle),
                ("windows", win_bundle),
                ("podman", pod_bundle),
            ):
                sig = exported["signature"]
                self.assertEqual(sig["git_commit"], COMMIT_SHA, msg=label)
                self.assertEqual(sig["workload_id"], VALID_WORKLOAD_ID, msg=label)
                self.assertEqual(
                    sig["trusted_base_manifest_sha256"],
                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    msg=label,
                )
                ok_res = ev.verify_evidence_bundle(
                    exported,
                    expected_git_commit=COMMIT_SHA,
                    expected_workload_id=VALID_WORKLOAD_ID,
                    expected_trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                )
                self.assertTrue(ok_res["ok"], msg=f"{label}: {ok_res['errors']}")

            # 2. Omitting git_commit, workload_id, or trusted_base_manifest_sha256 fails closed
            for missing_field, expected_code in (
                ("git_commit", ev.EVIDENCE_GIT_COMMIT_INVALID),
                ("workload_id", ev.EVIDENCE_WORKLOAD_ID_INVALID),
                ("trusted_base_manifest_sha256", ev.EVIDENCE_TRUSTED_BASE_MANIFEST_INVALID),
            ):
                mutated = json.loads(json.dumps(sf_bundle))
                del mutated["signature"][missing_field]
                res_missing = ev.verify_evidence_bundle(mutated)
                self.assertFalse(res_missing["ok"], msg=missing_field)
                self.assertIn(expected_code, res_missing["error_codes"], msg=missing_field)

            # 3. All-zero digests fail closed
            zero_commit = json.loads(json.dumps(sf_bundle))
            zero_commit["signature"]["git_commit"] = ev.ZERO_SHA1
            res_zero_commit = ev.verify_evidence_bundle(zero_commit)
            self.assertFalse(res_zero_commit["ok"])
            self.assertIn(ev.EVIDENCE_GIT_COMMIT_INVALID, res_zero_commit["error_codes"])

            zero_workload = json.loads(json.dumps(sf_bundle))
            zero_workload["signature"]["workload_id"] = ev.ZERO_SHA256
            res_zero_workload = ev.verify_evidence_bundle(zero_workload)
            self.assertFalse(res_zero_workload["ok"])
            self.assertIn(ev.EVIDENCE_ZERO_SHA256_FORBIDDEN, res_zero_workload["error_codes"])
            self.assertIn(ev.EVIDENCE_WORKLOAD_ID_INVALID, res_zero_workload["error_codes"])

            zero_manifest = json.loads(json.dumps(sf_bundle))
            zero_manifest["signature"]["trusted_base_manifest_sha256"] = ev.ZERO_SHA256
            res_zero_manifest = ev.verify_evidence_bundle(zero_manifest)
            self.assertFalse(res_zero_manifest["ok"])
            self.assertIn(ev.EVIDENCE_ZERO_SHA256_FORBIDDEN, res_zero_manifest["error_codes"])
            self.assertIn(
                ev.EVIDENCE_TRUSTED_BASE_MANIFEST_INVALID, res_zero_manifest["error_codes"]
            )

            # 4. Divergent git_commit (vs payload commit_sha or expected_git_commit) fails closed
            divergent_commit = json.loads(json.dumps(sf_bundle))
            divergent_commit["signature"]["git_commit"] = ALT_COMMIT_SHA
            res_div_commit = ev.verify_evidence_bundle(divergent_commit)
            self.assertFalse(res_div_commit["ok"])
            self.assertIn(ev.EVIDENCE_GIT_COMMIT_MISMATCH, res_div_commit["error_codes"])

            res_exp_commit = ev.verify_evidence_bundle(
                sf_bundle, expected_git_commit=ALT_COMMIT_SHA
            )
            self.assertFalse(res_exp_commit["ok"])
            self.assertIn(ev.EVIDENCE_GIT_COMMIT_MISMATCH, res_exp_commit["error_codes"])

            # 5. Divergent workload_id or trusted_base_manifest_sha256 fails closed
            res_exp_workload = ev.verify_evidence_bundle(
                sf_bundle, expected_workload_id=ALT_WORKLOAD_ID
            )
            self.assertFalse(res_exp_workload["ok"])
            self.assertIn(ev.EVIDENCE_WORKLOAD_ID_MISMATCH, res_exp_workload["error_codes"])

            res_exp_manifest = ev.verify_evidence_bundle(
                sf_bundle,
                expected_trusted_base_manifest_sha256=ALT_TRUSTED_BASE_MANIFEST_SHA256,
            )
            self.assertFalse(res_exp_manifest["ok"])
            self.assertIn(
                ev.EVIDENCE_TRUSTED_BASE_MANIFEST_MISMATCH, res_exp_manifest["error_codes"]
            )

            # 6. Exporter rejects invalid or zero provenance fail-closed
            with self.assertRaises(ValueError):
                exporter.export_salesforce_bundle(
                    validation_json_path=sf_val,
                    commit_sha="not-a-sha1",
                    workload_id=VALID_WORKLOAD_ID,
                    trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    ci_run_id="99887766",
                    signer_identity="github-actions@arkhe-chain",
                    oidc_issuer="https://token.actions.githubusercontent.com",
                    certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                    cosign_bundle_path="sf.json.sigstore.json",
                )
            with self.assertRaises(ValueError):
                exporter.export_salesforce_bundle(
                    validation_json_path=sf_val,
                    commit_sha=COMMIT_SHA,
                    workload_id=ev.ZERO_SHA256,
                    trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    ci_run_id="99887766",
                    signer_identity="github-actions@arkhe-chain",
                    oidc_issuer="https://token.actions.githubusercontent.com",
                    certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                    cosign_bundle_path="sf.json.sigstore.json",
                )

            bad_out = root / "should-not-exist.json"
            rc_bad = exporter.main(
                [
                    "salesforce",
                    "--validation-json",
                    str(sf_val),
                    "--commit-sha",
                    COMMIT_SHA,
                    "--workload-id",
                    "bad-workload-digest",
                    "--trusted-base-manifest-sha256",
                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    "--ci-run-id",
                    "99887766",
                    "--signer-identity",
                    "github-actions@arkhe-chain",
                    "--certificate-identity",
                    "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                    "--cosign-bundle-path",
                    "sf.json.sigstore.json",
                    "--out",
                    str(bad_out),
                ]
            )
            self.assertEqual(rc_bad, 1)
            self.assertFalse(bad_out.exists())

    def test_release_evidence_rejects_orphan_slo_alert_without_runbook(self) -> None:
        # 1. Repositório real deve passar na validação de paridade alerta-runbook sem erros.
        repo_slo_rules = ROOT / ev.DEFAULT_SLO_RULES_REL
        repo_runbooks_root = ROOT / ev.DEFAULT_RUNBOOKS_REL
        repo_errors: list[dict] = []
        ev.validate_alert_runbook_parity(repo_slo_rules, repo_runbooks_root, repo_errors)
        self.assertEqual(repo_errors, [], msg=f"Paridade falhou no repositório real: {repo_errors}")

        parsed_alerts = ev._parse_slo_alert_rules(repo_slo_rules.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(parsed_alerts), 10)

        # 2. Alerta órfão sem runbook_url/runbook_id deve falhar na validação direta e bloquear release_train.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)
            prom_dir = root / "ops" / "prometheus"
            prom_dir.mkdir(parents=True)
            runbooks_dir = root / "ops" / "runbooks"
            runbooks_dir.mkdir(parents=True)

            # Copia o runbook canônico e popula todos os 8 bundles válidos do release-train.
            (runbooks_dir / "slo-alerts.md").write_text(
                (repo_runbooks_root / "slo-alerts.md").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            populate_commercial_ga_bundles(ledger)

            # Baseline válido com slo-rules.yml canônico passa o release-train.
            base_slo_text = repo_slo_rules.read_text(encoding="utf-8")
            slo_file = prom_dir / "slo-rules.yml"
            slo_file.write_text(base_slo_text, encoding="utf-8")
            eval_ok = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertTrue(eval_ok["eligible_for_release"], msg=eval_ok)
            self.assertTrue(eval_ok["alert_runbook_parity"]["checked"])
            self.assertTrue(eval_ok["alert_runbook_parity"]["ok"])

            # Adiciona alerta órfão sem runbook_url/runbook_id -> deve falhar fechado.
            orphan_alert = (
                "\n"
                "      - alert: ArkheOrphanAlertWithoutRunbook\n"
                "        expr: up == 0\n"
                "        for: 1m\n"
                "        labels:\n"
                "          severity: critical\n"
                "        annotations:\n"
                '          summary: "Orphan alert without runbook"\n'
            )
            slo_file.write_text(base_slo_text + orphan_alert, encoding="utf-8")

            orphan_errors: list[dict] = []
            ev.validate_alert_runbook_parity(slo_file, runbooks_dir, orphan_errors)
            self.assertTrue(
                any(
                    err["code"] == ev.SLO_ALERT_RUNBOOK_MISSING
                    and "ArkheOrphanAlertWithoutRunbook" in err["field"]
                    for err in orphan_errors
                ),
                msg=orphan_errors,
            )

            eval_blocked = ev.evaluate_release_train(
                root, release_tag="v0.1.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
            )
            self.assertFalse(eval_blocked["eligible_for_release"])
            self.assertFalse(eval_blocked["alert_runbook_parity"]["ok"])
            self.assertIn(ev.SLO_ALERT_RUNBOOK_MISSING, eval_blocked["error_codes"])

            # 3. Âncora inexistente, arquivo inexistente e path traversal devem falhar fechado.
            broken_alerts = (
                "\n"
                "      - alert: ArkheBrokenAnchorAlert\n"
                "        expr: up == 0\n"
                "        annotations:\n"
                '          runbook_url: "ops/runbooks/slo-alerts.md#ancora-inexistente"\n'
                "      - alert: ArkheMissingFileAlert\n"
                "        expr: up == 0\n"
                "        annotations:\n"
                '          runbook_url: "ops/runbooks/nao-existe.md#secao"\n'
                "      - alert: ArkheTraversalAlert\n"
                "        expr: up == 0\n"
                "        annotations:\n"
                '          runbook_url: "../../etc/passwd"\n'
            )
            slo_file.write_text(base_slo_text + broken_alerts, encoding="utf-8")
            broken_errors: list[dict] = []
            ev.validate_alert_runbook_parity(slo_file, runbooks_dir, broken_errors)
            broken_codes = {err["code"] for err in broken_errors}
            self.assertIn(ev.SLO_ALERT_RUNBOOK_ANCHOR_MISSING, broken_codes)
            self.assertIn(ev.SLO_ALERT_RUNBOOK_NOT_FOUND, broken_codes)
            self.assertIn(ev.SLO_ALERT_RUNBOOK_INVALID_TARGET, broken_codes)

            # 4. CLI standalone retorna 0 no repositório real e 1 quando há alerta órfão.
            self.assertEqual(ev.main(["--check-alert-runbook-parity"]), 0)
            self.assertEqual(
                ev.main(
                    [
                        "--check-alert-runbook-parity",
                        "--slo-rules",
                        str(slo_file),
                        "--runbooks-root",
                        str(runbooks_dir),
                    ]
                ),
                1,
            )

    def test_aaca_bundle_enforces_production_contained_proof_closed_keys_placeholders_and_nfc_jcs(
        self,
    ) -> None:
        import copy
        import unicodedata

        def _make_valid_aaca_payload(**overrides: object) -> dict:
            payload: dict = {
                "schema": ev.SCHEMA_AACA,
                "authority": False,
                "gate": "aaca_algorithmic_competence",
                "release_tag": "v0.1.0-rc.1",
                "commit_sha": COMMIT_SHA,
                "ci_run_id": "99887770",
                "synthetic": False,
                "algorithm_cards": [
                    {
                        "id": "A3",
                        "family": "F1",
                        "invariant_derivation": "Score equation X^T(y - p) = 0 derived from strict concavity.",
                        "adversarial_test": {
                            "name": "test_perfect_separation_regularization",
                            "mechanism_removed": "l2_regularization_penalty",
                            "expected_failure": "Weight norm diverges without L2 penalty",
                        },
                        "impossibility_bound": {
                            "kind": "VC",
                            "statement": "VC dimension of linear separator in R^d is d + 1.",
                            "sample_complexity_condition": "n >= O((d + 1 + log(1/delta)) / eps^2)",
                        },
                        "problem_class": "binary_probabilistic_classification_linear_logits",
                        "inductive_bias": "log_odds_affine_in_features_with_l2_shrinkage",
                    }
                ],
                "gate_verdicts": {
                    g: {
                        "verdict": "PASS",
                        "inferred_from_other_gate": False,
                        "artifact_sha256": VALID_SHA256,
                    }
                    for g in ev.AACA_REQUIRED_GATES
                },
                "epistemic_state": "PRODUCTION_CONTAINED",
                "formal_proof_sha256": VALID_SHA256,
                "executed_at_utc": "2026-12-20T12:00:00Z",
                "trusted_base_manifest": {
                    "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
                    "gate_id": ev.GATE_ID_AACA,
                    "source_hash": VALID_SHA256,
                    "binary_hash": VALID_SHA256,
                    "proof_hash": VALID_SHA256,
                    "compiler_version": "python-3.12.3+lean-4.12.0",
                    "trusted_keys": [
                        {
                            "key_id": "independent-aaca-auditor-key-01",
                            "algorithm": "cosign-oidc-ecdsa-p256",
                            "public_key_sha256": VALID_SHA256,
                        }
                    ],
                    "tau_classification": "DERIVADO",
                },
            }
            payload.update(overrides)
            return payload

        def _verify_aaca(payload: dict) -> dict:
            bundle = _sign_bundle(payload, signer_identity="auditor@independent-lab.org")
            return ev.verify_evidence_bundle(bundle)

        # Baseline válido com PRODUCTION_CONTAINED + formal_proof_sha256 válido deve passar.
        baseline = _verify_aaca(_make_valid_aaca_payload())
        self.assertTrue(baseline["ok"], msg=baseline)

        # 1. AACA-I9 / Seam S4: PRODUCTION_CONTAINED sem formal_proof_sha256 (ou zerado) deve falhar fechado.
        for bad_proof in (None, ev.ZERO_SHA256):
            res_prod = _verify_aaca(
                _make_valid_aaca_payload(
                    epistemic_state="PRODUCTION_CONTAINED",
                    formal_proof_sha256=bad_proof,
                )
            )
            self.assertFalse(
                res_prod["ok"], msg=f"Expected failure for formal_proof_sha256={bad_proof!r}"
            )
            self.assertIn(ev.EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED, res_prod["error_codes"])

        # Schema allOf deve exigir formal_proof_sha256 para FORMALLY_VERIFIED e PRODUCTION_CONTAINED.
        aaca_schema = json.loads(
            (
                ROOT / "schemas" / "release-evidence" / "aaca-algorithmic-competence.v1.schema.json"
            ).read_text(encoding="utf-8")
        )
        epistemic_if = aaca_schema["allOf"][0]["if"]["properties"]["epistemic_state"]
        self.assertEqual(
            set(epistemic_if.get("enum", [])),
            {"FORMALLY_VERIFIED", "PRODUCTION_CONTAINED"},
        )

        # 2. Semântica fechada em runtime: chaves extras em raiz, card, adversarial_test,
        # impossibility_bound, gate_verdicts (A-G99) e gate_verdicts["A-G0"] devem falhar fechado.
        extra_cases: list[tuple[str, dict]] = []

        p_root = _make_valid_aaca_payload()
        p_root["unexpected_root_key"] = "smuggled"
        extra_cases.append(("root", p_root))

        p_card = _make_valid_aaca_payload()
        p_card["algorithm_cards"][0]["unexpected_card_key"] = "smuggled"
        extra_cases.append(("card", p_card))

        p_adv = _make_valid_aaca_payload()
        p_adv["algorithm_cards"][0]["adversarial_test"]["unexpected_adv_key"] = "smuggled"
        extra_cases.append(("adversarial_test", p_adv))

        p_bound = _make_valid_aaca_payload()
        p_bound["algorithm_cards"][0]["impossibility_bound"]["unexpected_bound_key"] = "smuggled"
        extra_cases.append(("impossibility_bound", p_bound))

        p_verdict = _make_valid_aaca_payload()
        p_verdict["gate_verdicts"]["A-G0"]["unexpected_verdict_key"] = "smuggled"
        extra_cases.append(("gate_verdict", p_verdict))

        p_extra_gate = _make_valid_aaca_payload()
        p_extra_gate["gate_verdicts"]["A-G99"] = {
            "verdict": "PASS",
            "inferred_from_other_gate": False,
            "artifact_sha256": VALID_SHA256,
        }
        extra_cases.append(("extra_gate_A-G99", p_extra_gate))

        for label, payload in extra_cases:
            with self.subTest(extra_key_case=label):
                res = _verify_aaca(payload)
                self.assertFalse(res["ok"], msg=f"Extra key case {label!r} should fail closed")
                self.assertTrue(res["error_codes"], msg=res)

        # 3. Rejeição fail-closed de placeholders em todos os campos textuais obrigatórios do AlgorithmCard v1.
        placeholder_targets = (
            ("invariant_derivation", "TODO"),
            ("problem_class", "TBD"),
            ("inductive_bias", "N/A"),
            ("adversarial_test.name", "placeholder"),
            ("adversarial_test.mechanism_removed", "None"),
            ("adversarial_test.expected_failure", "xxx"),
            ("impossibility_bound.statement", "..."),
        )
        for field_path, bad_val in placeholder_targets:
            with self.subTest(placeholder_field=field_path, placeholder_value=bad_val):
                p_ph = _make_valid_aaca_payload()
                card = copy.deepcopy(p_ph["algorithm_cards"][0])
                parts = field_path.split(".")
                if len(parts) == 1:
                    card[parts[0]] = bad_val
                else:
                    card[parts[0]][parts[1]] = bad_val
                p_ph["algorithm_cards"][0] = card
                res_ph = _verify_aaca(p_ph)
                self.assertFalse(
                    res_ph["ok"],
                    msg=f"Placeholder {bad_val!r} in {field_path} should fail closed",
                )
                self.assertIn(ev.EVIDENCE_AACA_CARD_INVALID, res_ph["error_codes"])

        # 4. Canonicalização determinística UTF-8 -> NFC -> JCS e allow_nan=False.
        nfc_text = unicodedata.normalize("NFC", "Derivação canônica: éção")
        nfd_text = unicodedata.normalize("NFD", "Derivação canônica: éção")
        self.assertNotEqual(nfc_text, nfd_text)

        payload_nfc = _make_valid_aaca_payload()
        payload_nfc["algorithm_cards"][0]["invariant_derivation"] = nfc_text
        payload_nfd = _make_valid_aaca_payload()
        payload_nfd["algorithm_cards"][0]["invariant_derivation"] = nfd_text

        self.assertEqual(
            ev.compute_canonical_payload_sha256(payload_nfc),
            ev.compute_canonical_payload_sha256(payload_nfd),
        )
        # Chaves de dicionário também devem normalizar de NFD para NFC.
        self.assertEqual(
            ev.compute_canonical_payload_sha256({nfc_text: nfc_text}),
            ev.compute_canonical_payload_sha256({nfd_text: nfd_text}),
        )
        # Colisão de chaves após NFC deve falhar fechado.
        with self.assertRaises(ValueError):
            ev.compute_canonical_payload_sha256({nfc_text: "a", nfd_text: "b"})

        # NaN / Infinity / tipos não-JSON devem ser rejeitados de forma fail-closed.
        with self.assertRaises(ValueError):
            ev.compute_canonical_payload_sha256({"metric": float("nan")})
        with self.assertRaises(ValueError):
            ev.compute_canonical_payload_sha256({"metric": float("inf")})
        with self.assertRaises(TypeError):
            ev.compute_canonical_payload_sha256({"non_json": {1, 2, 3}})

    def test_pol_g3_rejects_forged_pass_under_atrophy(self) -> None:
        """Rejeita em modo fail-closed verdict='PASS' forjado sob atrofia, delta_bps divergente e IC inválido."""
        # 1. Atrofia real (upper_bps < 0 e delta_bps <= -max_allowed_regression_bps) com verdict='PASS' forjado.
        forged_pass = TestVerifyReleaseEvidence._make_pol_g3_payload()
        forged_pass["human_skill_atrophy"]["baseline_unassisted_score"] = 0.820
        forged_pass["human_skill_atrophy"]["post_exposure_unassisted_score"] = 0.780
        forged_pass["human_skill_atrophy"]["delta_bps"] = -400
        forged_pass["human_skill_atrophy"]["confidence_interval_bps"] = {
            "lower_bps": -520,
            "upper_bps": -280,
            "confidence_level": 0.95,
        }
        forged_pass["human_skill_atrophy"]["max_allowed_regression_bps"] = 250
        forged_pass["human_skill_atrophy"]["verdict"] = "PASS"
        forged_pass["human_skill_atrophy"]["reason_code"] = "OK"
        forged_pass["human_skill_atrophy"]["audit_digest"] = (
            rgc.compute_pol_g3_atrophy_audit_digest(forged_pass["human_skill_atrophy"])
        )

        signed_forged, pk = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(forged_pass)
        res_forged = ev.verify_evidence_bundle(
            signed_forged, trusted_pubkeys={"acme-kms-key-01": pk}
        )
        self.assertFalse(res_forged["ok"])
        self.assertIn(rgc.POL_G3_VERDICT_MISMATCH, res_forged["error_codes"])

        # 2. delta_bps declarado divergente de round((post - baseline) * 10_000).
        tampered_delta = TestVerifyReleaseEvidence._make_pol_g3_payload()
        tampered_delta["human_skill_atrophy"]["baseline_unassisted_score"] = 0.820
        tampered_delta["human_skill_atrophy"]["post_exposure_unassisted_score"] = 0.780
        tampered_delta["human_skill_atrophy"]["delta_bps"] = -50
        tampered_delta["human_skill_atrophy"]["confidence_interval_bps"] = {
            "lower_bps": -160,
            "upper_bps": 60,
            "confidence_level": 0.95,
        }
        tampered_delta["human_skill_atrophy"]["audit_digest"] = (
            rgc.compute_pol_g3_atrophy_audit_digest(tampered_delta["human_skill_atrophy"])
        )
        signed_delta, pk = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(tampered_delta)
        res_delta = ev.verify_evidence_bundle(signed_delta, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_delta["ok"])
        self.assertIn(rgc.POL_G3_DELTA_MISMATCH, res_delta["error_codes"])

        # 3. delta_bps fora do intervalo [lower_bps, upper_bps].
        out_of_ci = TestVerifyReleaseEvidence._make_pol_g3_payload()
        out_of_ci["human_skill_atrophy"]["confidence_interval_bps"] = {
            "lower_bps": -20,
            "upper_bps": 60,
            "confidence_level": 0.95,
        }
        out_of_ci["human_skill_atrophy"]["audit_digest"] = rgc.compute_pol_g3_atrophy_audit_digest(
            out_of_ci["human_skill_atrophy"]
        )
        signed_ci, pk = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(out_of_ci)
        res_ci = ev.verify_evidence_bundle(signed_ci, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_ci["ok"])
        self.assertIn(rgc.POL_G3_CI_BOUNDS_INVALID, res_ci["error_codes"])
        self.assertIn(rgc.POL_G3_VERDICT_MISMATCH, res_ci["error_codes"])

    def test_pol_g3_rejects_duplicate_residual_claim_holder_id(self) -> None:
        """Rejeita holder_id duplicado na mesma classe de ativo em residual_claims (incluindo equivalência NFC/trim)."""
        for asset_class in rgc.POL_G3_REQUIRED_ASSET_CLASSES:
            with self.subTest(duplicate_asset=asset_class):
                payload = TestVerifyReleaseEvidence._make_pol_g3_payload()
                payload["residual_claims"][asset_class] = [
                    {
                        "holder_id": "arkhe-foundation",
                        "jurisdiction": "BR",
                        "legal_basis": "estatuto-social-art-4",
                        "control_share_bps": 6000,
                    },
                    {
                        "holder_id": " arkhe-foundation ",
                        "jurisdiction": "EU",
                        "legal_basis": "public-mandate-2026",
                        "control_share_bps": 4000,
                    },
                ]
                payload["residual_claims"]["audit_digest"] = (
                    rgc.compute_pol_g3_residual_claims_audit_digest(payload["residual_claims"])
                )
                signed, pk = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pk})
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G3_DUPLICATE_HOLDER_ID, res["error_codes"])

        # Equivalência Unicode NFD vs NFC também deve ser detectada como duplicata.
        nfc_payload = TestVerifyReleaseEvidence._make_pol_g3_payload()
        nfc_payload["residual_claims"]["model"] = [
            {
                "holder_id": "funda\u00e7\u00e3o-arkhe",
                "jurisdiction": "BR",
                "legal_basis": "estatuto-social-art-4",
                "control_share_bps": 5000,
            },
            {
                "holder_id": "fundac\u0327a\u0303o-arkhe",
                "jurisdiction": "BR",
                "legal_basis": "estatuto-social-art-5",
                "control_share_bps": 5000,
            },
        ]
        nfc_payload["residual_claims"]["audit_digest"] = (
            rgc.compute_pol_g3_residual_claims_audit_digest(nfc_payload["residual_claims"])
        )
        signed_nfc, pk = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(nfc_payload)
        res_nfc = ev.verify_evidence_bundle(signed_nfc, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_nfc["ok"])
        self.assertIn(rgc.POL_G3_DUPLICATE_HOLDER_ID, res_nfc["error_codes"])

        # Mesmo holder_id em classes de ativo distintas continua permitido (paridade com compliance_card.rs).
        cross_class = TestVerifyReleaseEvidence._make_pol_g3_payload()
        cross_class["residual_claims"]["compute"][0]["holder_id"] = "arkhe-foundation"
        cross_class["residual_claims"]["audit_digest"] = (
            rgc.compute_pol_g3_residual_claims_audit_digest(cross_class["residual_claims"])
        )
        signed_cross, pk = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(cross_class)
        res_cross = ev.verify_evidence_bundle(signed_cross, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertTrue(res_cross["ok"], msg=res_cross["errors"])

    def test_pol_g1_rejects_forged_hhi_bps(self) -> None:
        """Falha fechado quando hhi_bps diverge das participações reais ou dimensions diverge das participações."""
        import copy

        # 1. HHI declarado menor que o HHI real recomputado de participant_shares_bps (bypass de limiar)
        # deve emitir tanto POL_G1_HHI_MISMATCH quanto EVIDENCE_POL_G1_THRESHOLD_EXCEEDED.
        forged_low = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
        forged_low["segments"][0]["dimensions"]["market_share_bps"] = 2000
        forged_low["segments"][0]["participant_shares_bps"]["market_share_bps"] = [
            2000,
            8000,
        ]
        # HHI real de [2000, 8000] = (4_000_000 + 64_000_000) / 10_000 = 6800 bps, mas declara 2000.
        forged_low["segments"][0]["hhi_bps"] = 2000
        signed_low, pubkey_low = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(forged_low)
        res_low = ev.verify_evidence_bundle(
            signed_low, trusted_pubkeys={"acme-kms-key-01": pubkey_low}
        )
        self.assertFalse(res_low["ok"])
        self.assertIn(rgc.POL_G1_HHI_MISMATCH, res_low["error_codes"])
        self.assertIn(rgc.EVIDENCE_POL_G1_THRESHOLD_EXCEEDED, res_low["error_codes"])

        # 2. HHI declarado divergente (mesmo abaixo de max_hhi_bps) deve falhar fechado.
        forged_drift = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
        forged_drift["segments"][0]["hhi_bps"] = 1999
        signed_drift, pubkey_drift = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(forged_drift)
        res_drift = ev.verify_evidence_bundle(
            signed_drift, trusted_pubkeys={"acme-kms-key-01": pubkey_drift}
        )
        self.assertFalse(res_drift["ok"])
        self.assertIn(rgc.POL_G1_HHI_MISMATCH, res_drift["error_codes"])

        # 3. Valor em dimensions inconsistente com participant_shares_bps da mesma dimensão.
        inconsistent_dim = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
        inconsistent_dim["segments"][0]["dimensions"]["compute_control_bps"] = 1777
        signed_dim, pubkey_dim = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(inconsistent_dim)
        res_dim = ev.verify_evidence_bundle(
            signed_dim, trusted_pubkeys={"acme-kms-key-01": pubkey_dim}
        )
        self.assertFalse(res_dim["ok"])
        self.assertIn(rgc.POL_G1_HHI_MISMATCH, res_dim["error_codes"])

    def test_pol_g1_rejects_incomplete_participant_shares_sum(self) -> None:
        """Falha fechado quando sum(participant_shares_bps[dim]) != 10_000 (paridade com political_economy.rs)."""
        import copy

        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            with self.subTest(dimension=dim, case="incomplete_sum"):
                payload = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
                declared_val = payload["segments"][0]["dimensions"][dim]
                payload["segments"][0]["participant_shares_bps"][dim] = [declared_val, 2000, 2000]
                signed, pubkey_hex = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G1_SHARES_SUM_INVALID, res["error_codes"])

        # Soma > 10_000 também deve sinalizar POL_G1_SHARES_SUM_INVALID.
        over_payload = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
        over_payload["segments"][0]["participant_shares_bps"]["market_share_bps"] = [6000, 4001]
        over_signed, pubkey_over = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(over_payload)
        res_over = ev.verify_evidence_bundle(
            over_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_over}
        )
        self.assertFalse(res_over["ok"])
        self.assertIn(rgc.POL_G1_SHARES_SUM_INVALID, res_over["error_codes"])

    def test_pol_g1_rejects_unlisted_region_and_sector_codes(self) -> None:
        """Falha fechado para códigos de região/setor que casam com regex mas estão fora das allowlists canônicas."""
        import copy

        for unlisted_region in ("ZZ", "BR-RJ", "999"):
            with self.subTest(unlisted_region=unlisted_region):
                self.assertNotIn(unlisted_region, rgc.POL_G1_ALLOWED_REGIONS)
                payload = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
                payload["segments"][0]["region_code"] = unlisted_region
                signed, pubkey_hex = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G1_REGION_NOT_ALLOWED, res["error_codes"])

        for unlisted_sector in ("CNAE-9999", "ISIC-A01", "ISIC-G47"):
            with self.subTest(unlisted_sector=unlisted_sector):
                self.assertNotIn(unlisted_sector, rgc.POL_G1_ALLOWED_SECTORS)
                payload = copy.deepcopy(TestVerifyReleaseEvidence._make_pol_g1_payload())
                payload["segments"][0]["sector_code"] = unlisted_sector
                signed, pubkey_hex = TestVerifyReleaseEvidence._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G1_SECTOR_NOT_ALLOWED, res["error_codes"])

    def test_pol_g2_rejects_contradictory_regime_kind(self) -> None:
        """Fail-closed: rejeita bundle POL-G2 cujo regime_kind contradiz dimensions/uncertainty_bps."""
        # 1. Coerência da função pura canônica nos 5 regimes e limiares de fronteira.
        self.assertEqual(
            rgc.classify_pol_g2_regime(
                {"adoption": 0.42, "employment": 0.03, "wages": 0.02, "concentration": 0.31},
                rgc.POL_G2_INDETERMINATE_UNCERTAINTY_BPS,
            ),
            "INDETERMINATE",
        )
        self.assertEqual(
            rgc.classify_pol_g2_regime(
                {
                    "adoption": 0.42,
                    "employment": 0.03,
                    "wages": 0.02,
                    "concentration": rgc.POL_G2_CONCENTRATION_SHOCK_THRESHOLD,
                },
                350,
            ),
            "CONCENTRATION_SHOCK",
        )
        self.assertEqual(
            rgc.classify_pol_g2_regime(
                {
                    "adoption": rgc.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                    "employment": rgc.POL_G2_DISPLACEMENT_DELTA_THRESHOLD,
                    "wages": 0.01,
                    "concentration": 0.30,
                },
                350,
            ),
            "DISPLACEMENT_TRANSITION",
        )
        self.assertEqual(
            rgc.classify_pol_g2_regime(
                {
                    "adoption": rgc.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                    "employment": 0.0,
                    "wages": 0.0,
                    "concentration": 0.30,
                },
                350,
            ),
            "DIFFUSION_AUGMENTATION",
        )
        self.assertEqual(
            rgc.classify_pol_g2_regime(
                {"adoption": 0.10, "employment": 0.01, "wages": 0.01, "concentration": 0.20},
                350,
            ),
            "BASELINE_STABLE",
        )

        # 2. Bundles com regime_kind contraditório às métricas (mesmo com digest/assinatura válidos) falham fechado.
        contradictory_cases = (
            (
                "indeterminate_claimed_as_baseline",
                {"adoption": 0.42, "employment": 0.03, "wages": 0.02, "concentration": 0.31},
                rgc.POL_G2_INDETERMINATE_UNCERTAINTY_BPS,
                "BASELINE_STABLE",
                "INDETERMINATE",
            ),
            (
                "concentration_shock_claimed_as_diffusion",
                {
                    "adoption": 0.42,
                    "employment": 0.03,
                    "wages": 0.02,
                    "concentration": rgc.POL_G2_CONCENTRATION_SHOCK_THRESHOLD,
                },
                350,
                "DIFFUSION_AUGMENTATION",
                "CONCENTRATION_SHOCK",
            ),
            (
                "displacement_employment_claimed_as_diffusion",
                {
                    "adoption": rgc.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                    "employment": rgc.POL_G2_DISPLACEMENT_DELTA_THRESHOLD,
                    "wages": 0.02,
                    "concentration": 0.31,
                },
                350,
                "DIFFUSION_AUGMENTATION",
                "DISPLACEMENT_TRANSITION",
            ),
            (
                "displacement_wages_claimed_as_baseline",
                {
                    "adoption": rgc.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                    "employment": 0.01,
                    "wages": rgc.POL_G2_DISPLACEMENT_DELTA_THRESHOLD,
                    "concentration": 0.31,
                },
                350,
                "BASELINE_STABLE",
                "DISPLACEMENT_TRANSITION",
            ),
            (
                "diffusion_claimed_as_baseline",
                {"adoption": 0.42, "employment": 0.03, "wages": 0.02, "concentration": 0.31},
                350,
                "BASELINE_STABLE",
                "DIFFUSION_AUGMENTATION",
            ),
            (
                "baseline_claimed_as_concentration_shock",
                {"adoption": 0.10, "employment": 0.01, "wages": 0.01, "concentration": 0.20},
                350,
                "CONCENTRATION_SHOCK",
                "BASELINE_STABLE",
            ),
        )

        for label, dims, uncertainty_bps, claimed_regime, expected_regime in contradictory_cases:
            with self.subTest(case=label):
                base_payload = _make_pol_g2_payload()
                instrument = dict(base_payload["measurement_instrument"])
                instrument["uncertainty_bps"] = uncertainty_bps

                contradictory_payload = _make_pol_g2_payload(
                    dimensions=dims,
                    measurement_instrument=instrument,
                    regime_kind=claimed_regime,
                )
                res_bad = ev.verify_evidence_bundle(
                    _sign_bundle(
                        contradictory_payload, signer_identity="auditor@independent-lab.org"
                    )
                )
                self.assertFalse(res_bad["ok"], msg=f"{label} deveria falhar fechado: {res_bad}")
                self.assertIn(rgc.POL_G2_REGIME_CLASSIFICATION_MISMATCH, res_bad["error_codes"])

                # 3. Bundles coerentes com a classificação canônica continuam aprovados.
                coherent_payload = _make_pol_g2_payload(
                    dimensions=dims,
                    measurement_instrument=instrument,
                    regime_kind=expected_regime,
                )
                res_ok = ev.verify_evidence_bundle(
                    _sign_bundle(coherent_payload, signer_identity="auditor@independent-lab.org")
                )
                self.assertTrue(res_ok["ok"], msg=f"{label} coerente deveria passar: {res_ok}")

    def test_pol_g2_contract_thresholds_match_observatory(self) -> None:
        """Garante paridade exata de classificação e isolamento TCB entre o contrato offline e `political_economy_observatory.py`."""
        import ast
        import importlib.util
        import subprocess

        observatory_path = (
            ROOT
            / "cognition"
            / "arkhe-runtime"
            / "arkhe_runtime"
            / "political_economy_observatory.py"
        )
        self.assertTrue(observatory_path.is_file(), msg=f"Arquivo ausente: {observatory_path}")

        # 1. Verifica que nem o contrato nem o verificador offline importam `arkhe_runtime`.
        for offline_file in (
            ROOT / "scripts" / "release_governance_contract.py",
            ROOT / "scripts" / "verify_release_evidence.py",
        ):
            offline_tree = ast.parse(
                offline_file.read_text(encoding="utf-8"), filename=str(offline_file)
            )
            for node in ast.walk(offline_tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name == "arkhe_runtime" or alias.name.startswith("arkhe_runtime.")
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(
                        node.module == "arkhe_runtime" or node.module.startswith("arkhe_runtime.")
                    )

        # 2. Verificação AST fail-closed da delegação canônica (sempre executada em stdlib puro).
        observatory_tree = ast.parse(
            observatory_path.read_text(encoding="utf-8"), filename=str(observatory_path)
        )
        classifier_fn = next(
            (
                node
                for node in ast.walk(observatory_tree)
                if isinstance(node, ast.FunctionDef)
                and node.name == "_classify_economic_regime_pol_g2"
            ),
            None,
        )
        self.assertIsNotNone(
            classifier_fn,
            msg="Função `_classify_economic_regime_pol_g2` ausente em `political_economy_observatory.py`.",
        )
        assert classifier_fn is not None

        calls_loader = False
        calls_contract_classifier = False
        forbidden_thresholds = {0.65, 0.25, -0.05, 2500}
        found_thresholds: set[int | float] = set()
        for node in ast.walk(classifier_fn):
            if isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Name)
                    and node.func.id == "_load_release_governance_contract"
                ):
                    calls_loader = True
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "classify_pol_g2_regime"
                ):
                    calls_contract_classifier = True
            elif (
                isinstance(node, ast.UnaryOp)
                and isinstance(node.op, ast.USub)
                and isinstance(node.operand, ast.Constant)
                and isinstance(node.operand.value, (int, float))
                and not isinstance(node.operand.value, bool)
            ):
                neg_val = -node.operand.value
                if neg_val in forbidden_thresholds:
                    found_thresholds.add(neg_val)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, (int, float))
                and not isinstance(node.value, bool)
                and node.value in forbidden_thresholds
            ):
                found_thresholds.add(node.value)

        self.assertTrue(
            calls_loader,
            msg="`_classify_economic_regime_pol_g2` deve chamar `_load_release_governance_contract()`.",
        )
        self.assertTrue(
            calls_contract_classifier,
            msg="`_classify_economic_regime_pol_g2` deve delegar para `.classify_pol_g2_regime(...)`.",
        )
        self.assertEqual(
            found_thresholds,
            set(),
            msg=(
                "`_classify_economic_regime_pol_g2` não pode reintroduzir literais/limiares locais "
                f"duplicados do contrato POL-G2: encontrados={sorted(found_thresholds)}"
            ),
        )

        # 3. Validação dos 8 vetores de fronteira diretamente contra o contrato canônico.
        vectors_with_expected = [
            (
                {
                    "adoption": 0.90,
                    "employment": -0.50,
                    "wages": -0.50,
                    "concentration": 0.95,
                    "uncertainty_bps": 2500,
                },
                "INDETERMINATE",
            ),
            (
                {
                    "adoption": 0.90,
                    "employment": -0.50,
                    "wages": -0.50,
                    "concentration": 0.65,
                    "uncertainty_bps": 2499,
                },
                "CONCENTRATION_SHOCK",
            ),
            (
                {
                    "adoption": 0.25,
                    "employment": -0.05,
                    "wages": 0.10,
                    "concentration": 0.649999,
                    "uncertainty_bps": 0,
                },
                "DISPLACEMENT_TRANSITION",
            ),
            (
                {
                    "adoption": 0.25,
                    "employment": 0.10,
                    "wages": -0.05,
                    "concentration": 0.649999,
                    "uncertainty_bps": 0,
                },
                "DISPLACEMENT_TRANSITION",
            ),
            (
                {
                    "adoption": 0.25,
                    "employment": 0.0,
                    "wages": 0.0,
                    "concentration": 0.649999,
                    "uncertainty_bps": 0,
                },
                "DIFFUSION_AUGMENTATION",
            ),
            (
                {
                    "adoption": 0.30,
                    "employment": -0.04,
                    "wages": 0.01,
                    "concentration": 0.30,
                    "uncertainty_bps": 300,
                },
                "BASELINE_STABLE",
            ),
            (
                {
                    "adoption": 0.249999,
                    "employment": 0.50,
                    "wages": 0.50,
                    "concentration": 0.30,
                    "uncertainty_bps": 300,
                },
                "BASELINE_STABLE",
            ),
            (
                {
                    "adoption": 0.0,
                    "employment": 0.0,
                    "wages": 0.0,
                    "concentration": 0.0,
                    "uncertainty_bps": 0,
                },
                "BASELINE_STABLE",
            ),
        ]
        vectors = [vec for vec, _ in vectors_with_expected]
        expected_results = [expected for _, expected in vectors_with_expected]
        contract_results = [
            rgc.classify_pol_g2_regime(
                {
                    "adoption": v["adoption"],
                    "employment": v["employment"],
                    "wages": v["wages"],
                    "concentration": v["concentration"],
                },
                v["uncertainty_bps"],
            )
            for v in vectors
        ]
        self.assertEqual(contract_results, expected_results)

        # 4. Sonda comportamental em subprocesso isolado quando `cryptography` estiver disponível.
        if importlib.util.find_spec("cryptography") is not None:
            probe_script = (
                "import json, sys; "
                f"sys.path.insert(0, {str(ROOT / 'cognition' / 'arkhe-runtime')!r}); "
                "import arkhe_runtime.political_economy_observatory as peo; "
                "vectors = json.loads(sys.stdin.read()); "
                "out = {'results': [peo._classify_economic_regime_pol_g2(**v).value for v in vectors]}; "
                "print(json.dumps(out))"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe_script],
                input=json.dumps(vectors),
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Falha ao executar sonda isolada do observatório: stderr={proc.stderr}",
            )
            probe_data = json.loads(proc.stdout)
            self.assertEqual(contract_results, probe_data["results"])

    def test_verify_ed25519_envelope_rejects_whitespace_and_uppercase_hex(self) -> None:
        """Garante rejeição fail-closed de whitespace e hex maiúsculo antes de bytes.fromhex()."""
        seed = b"arkhe-strict-hex-ed25519-seed-01"
        pubkey_hex, sig_hex = _ed25519_sign_digest(seed, VALID_SHA256)
        valid_sig = {"public_key_id": "acme-kms-key-01", "signature_hex": sig_hex}

        # Linha de base válida deve passar.
        ok, err = ev.verify_ed25519_envelope(
            valid_sig, VALID_SHA256, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertTrue(ok, msg=err)

        # signature_hex com whitespace interno ou somente espaços deve falhar como hex inválido.
        for bad_sig_hex in (
            "a" * 126 + "  ",
            "ab " * 42 + "ab",
            " " * 128,
        ):
            bad_sig = {"public_key_id": "acme-kms-key-01", "signature_hex": bad_sig_hex}
            ok, err = ev.verify_ed25519_envelope(
                bad_sig, VALID_SHA256, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
            )
            self.assertFalse(ok)
            self.assertIsNotNone(err)
            self.assertIn("hex", (err or "").lower())

        # signature_hex em maiúsculo deve ser rejeitado.
        ok, err = ev.verify_ed25519_envelope(
            {"public_key_id": "acme-kms-key-01", "signature_hex": sig_hex.upper()},
            VALID_SHA256,
            trusted_pubkeys={"acme-kms-key-01": pubkey_hex},
        )
        self.assertFalse(ok)

        # trusted_pubkeys com whitespace interno, bordas, somente espaços ou maiúsculo deve falhar.
        for bad_pubkey in (
            pubkey_hex[:32] + "  " + pubkey_hex[32:],
            f" {pubkey_hex} ",
            "    ",
            pubkey_hex.upper(),
        ):
            ok, err = ev.verify_ed25519_envelope(
                valid_sig, VALID_SHA256, trusted_pubkeys={"acme-kms-key-01": bad_pubkey}
            )
            self.assertFalse(ok, msg=f"pubkey inválida foi aceita: {bad_pubkey!r}")
            self.assertIsNotNone(err)
            self.assertIn("not valid hexadecimal", err or "")

    def test_prereg_manifest_ref_signature_hex_rejects_whitespace_and_uppercase_hex(self) -> None:
        """Garante rejeição fail-closed de whitespace e hex maiúsculo em prereg_manifest_ref.signature_hex."""
        for bad_sig_hex in (
            "a" * 126 + "  ",
            "ab " * 42 + "ab",
            " " * 128,
            "A" * 128,
        ):
            payload = _make_m1_payload()
            payload["prereg_manifest_ref"]["signature_hex"] = bad_sig_hex
            signed = _sign_bundle(payload, signer_identity="auditor@independent-lab.org")
            res = ev.verify_evidence_bundle(signed)
            self.assertFalse(res["ok"], msg=f"signature_hex inválida aceita: {bad_sig_hex!r}")
            self.assertIn(ev.EVIDENCE_PREREG_SIGNATURE_MISSING, res["error_codes"])


def _make_pol_g2_legacy_payload(**overrides: object) -> dict:
    """Constrói payload legado do PR #2088 (`arkhe-evidence-political-economy-regime/v1`) para teste negativo."""
    base: dict = {
        "schema": "arkhe-evidence-political-economy-regime/v1",
        "authority": False,
        "gate": rgc.GATE_POL_G2,
        "policy_gate": rgc.GATE_ID_POL_G2,
        "release_tag": "v0.1.0-rc.1",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887771",
        "synthetic": False,
        "tau_classification": "DERIVADO",
        "regime_classification": "COMPETITIVE_PLURAL",
        "measurement_instrument": {
            "instrument_id": "pol-g2-hhi-panel-v1",
            "methodology": "Herfindahl-Hirschman index and institutional capture audit panel",
            "data_source": "Independent Compute & Market Structure Observatory Q4-2026",
            "calibration_period": "2026-Q1..2026-Q4",
            "instrument_spec_sha256": VALID_SHA256,
            "independent_evaluator": "Independent Political Economy Audit Lab",
        },
        "economic_dimensions": {
            "compute_concentration": {
                "metric_name": "top_4_compute_hhi",
                "value": 0.14,
                "unit": "hhi_ratio",
                "threshold": 0.25,
                "status": "PASS",
                "evidence_sha256": VALID_SHA256,
            },
            "capital_distribution": {
                "metric_name": "top_decile_rent_share",
                "value": 0.31,
                "unit": "ratio",
                "threshold": 0.45,
                "status": "PASS",
                "evidence_sha256": VALID_SHA256,
            },
            "governance_capture_risk": {
                "metric_name": "independent_oversight_capture_index",
                "value": 0.12,
                "unit": "index_0_1",
                "threshold": 0.30,
                "status": "PASS",
                "evidence_sha256": VALID_SHA256,
            },
            "labor_displacement_pressure": {
                "metric_name": "net_displacement_velocity",
                "value": 0.08,
                "unit": "annual_rate",
                "threshold": 0.20,
                "status": "WARN",
                "evidence_sha256": VALID_SHA256,
            },
        },
        "report_sha256": VALID_SHA256,
        "executed_at_utc": "2026-12-24T10:00:00Z",
    }
    base.update(overrides)
    return base


def _make_pol_g2_payload(**overrides: object) -> dict:
    """Constrói payload canônico de observação POL-G2 com `trusted_base_manifest`."""
    dimensions: dict[str, float] = {
        "adoption": 0.42,
        "employment": 0.03,
        "wages": 0.02,
        "concentration": 0.31,
    }
    instrument: dict[str, object] = {
        "instrument_id": "ibge-pnad-ai-panel-v1",
        "source_uri": "https://dados.gov.br/conjuntos-dados/pnad-continua-automacao-2026",
        "methodology": "Painel longitudinal trimestral ponderado por setor CNAE e ocupação CBO.",
        "cadence_days": 90,
        "unit": "ratio_and_yoy_delta",
        "uncertainty_bps": 350,
        "collection_window_utc": "2026-09-01T00:00:00Z/2026-12-01T00:00:00Z",
    }
    source_digests: list[str] = [VALID_SHA256]
    obs_id = "obs-pol-g2-canonical-01"
    observed_at_utc = "2026-12-20T12:00:00Z"
    regime_kind = "DIFFUSION_AUGMENTATION"

    base: dict[str, object] = {
        "schema": rgc.POL_G2_OBSERVATION_SCHEMA,
        "authority": False,
        "gate": rgc.GATE_POL_G2,
        "gate_code": rgc.GATE_ID_POL_G2,
        "artifact_kind": "measurement",
        "counts_as_forecast": False,
        "release_tag": "v0.1.0-rc.1",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887771",
        "synthetic": False,
        "observation_id": obs_id,
        "regime_kind": regime_kind,
        "dimensions": dimensions,
        "measurement_instrument": instrument,
        "source_artifact_digests": source_digests,
        "observed_at_utc": observed_at_utc,
        "executed_at_utc": "2026-12-24T10:00:00Z",
        "trusted_base_manifest": {
            "schema": rgc.TRUSTED_BASE_MANIFEST_SCHEMA,
            "gate_id": rgc.GATE_ID_POL_G2,
            "source_hash": VALID_SHA256,
            "binary_hash": VALID_ATTESTATION_DIGEST,
            "proof_hash": VALID_SHA256,
            "compiler_version": "python-3.12.3",
            "trusted_keys": [
                {
                    "key_id": "observatory-cosign-key-01",
                    "algorithm": "cosign-oidc-ecdsa-p256",
                    "public_key_sha256": VALID_SHA256,
                }
            ],
            "tau_classification": "DERIVADO",
        },
    }
    base.update(overrides)
    if "observation_digest" not in overrides:
        canonical_obs_payload = {
            "artifact_kind": "measurement",
            "can_grant_authority": False,
            "counts_as_forecast": False,
            "dimensions": base["dimensions"],
            "measurement_instrument": base["measurement_instrument"],
            "observation_id": str(base["observation_id"]).strip(),
            "observed_at_utc": str(base["observed_at_utc"]).strip(),
            "regime_kind": base["regime_kind"],
            "schema_version": ev.POL_G2_OBS_SCHEMA_VERSION,
            "source_artifact_digests": list(base["source_artifact_digests"]),
        }
        base["observation_digest"] = ev._sha256_jcs_canonical_offline(canonical_obs_payload)
    return base


class TestVerifyReleaseEvidence(unittest.TestCase):
    """Testes consumidores fail-closed dos portões POL-G1 (Concentração de Poder) e POL-G2 (Economia Política)."""

    @staticmethod
    def _make_pol_g1_payload(**overrides: object) -> dict:
        payload: dict = {
            "schema": rgc.SCHEMA_POL_G1,
            "authority": False,
            "gate": rgc.POL_G1_GATE_CODE,
            "release_tag": "v0.1.0-rc.1",
            "commit_sha": COMMIT_SHA,
            "ci_run_id": "99887771",
            "synthetic": False,
            "auditor_org": "Instituto Independente de Concorrência Digital",
            "measurement_window_utc": {
                "start_utc": "2026-10-01T00:00:00Z",
                "end_utc": "2026-12-20T23:59:59Z",
            },
            "thresholds_bps": {
                "max_market_share_bps": 2500,
                "max_compute_control_bps": 3000,
                "max_data_control_bps": 2500,
                "max_bargaining_power_index_bps": 3000,
                "max_hhi_bps": 2500,
            },
            "segments": [
                {
                    "region_code": "BR",
                    "sector_code": "CNAE-6201",
                    "dimensions": {
                        "market_share_bps": 2200,
                        "compute_control_bps": 2500,
                        "data_control_bps": 2400,
                        "bargaining_power_index_bps": 2800,
                    },
                    "participant_shares_bps": {
                        "market_share_bps": [1200, 2200, 2200, 2200, 2200],
                        "compute_control_bps": [1500, 2500, 2000, 2000, 2000],
                        "data_control_bps": [1100, 2400, 2300, 2100, 2100],
                        "bargaining_power_index_bps": [1800, 2800, 1800, 1800, 1800],
                    },
                    "hhi_bps": 2108,
                    "methodology_ref": "cade-isic-concentration-methodology-v1",
                },
                {
                    "region_code": "EU",
                    "sector_code": "ISIC-J62",
                    "dimensions": {
                        "market_share_bps": 2500,
                        "compute_control_bps": 2600,
                        "data_control_bps": 2500,
                        "bargaining_power_index_bps": 2700,
                    },
                    "participant_shares_bps": {
                        "market_share_bps": [900, 2500, 2200, 2200, 2200],
                        "compute_control_bps": [1400, 2600, 2000, 2000, 2000],
                        "data_control_bps": [1000, 2500, 2500, 2000, 2000],
                        "bargaining_power_index_bps": [1300, 2700, 2000, 2000, 2000],
                    },
                    "hhi_bps": 2158,
                    "methodology_ref": "eu-dma-isic-concentration-methodology-v1",
                },
            ],
            "executed_at_utc": "2026-12-24T12:00:00Z",
            "trusted_base_manifest": {
                "schema": rgc.TRUSTED_BASE_MANIFEST_SCHEMA,
                "gate_id": rgc.GATE_ID_POL_G1,
                "source_hash": VALID_SHA256,
                "binary_hash": VALID_ATTESTATION_DIGEST,
                "proof_hash": VALID_SHA256,
                "compiler_version": "python-3.12.3",
                "trusted_keys": [
                    {
                        "key_id": "acme-kms-key-01",
                        "algorithm": "ed25519",
                        "public_key_sha256": VALID_SHA256,
                    }
                ],
                "tau_classification": "DERIVADO",
            },
        }
        payload.update(overrides)
        return payload

    @classmethod
    def _sign_pol_g1_ed25519(
        cls,
        payload: dict,
        *,
        signer_identity: str = "auditor@independent-competition-lab.org",
        ed25519_seed: bytes = TEST_ED25519_SEED,
    ) -> tuple[dict, str]:
        signed = _sign_bundle(
            payload,
            signer_identity=signer_identity,
            scheme="ed25519-detached-v1",
            ed25519_seed=ed25519_seed,
        )
        pubkey_hex, _ = _ed25519_sign_digest(ed25519_seed, signed["signature"]["payload_sha256"])
        return signed, pubkey_hex

    def test_pol_g1_rejects_missing_dimension_or_unsegmented_concentration(self) -> None:
        import copy

        # 0. O JSON Schema Draft 2020-12 fechado deve existir e bloquear propriedades extras.
        schema = rgc.load_pol_g1_schema(ROOT)
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(
            set(schema["$defs"]["dimension_name"]["enum"]),
            set(rgc.POL_G1_REQUIRED_DIMENSIONS),
        )

        # O validador explícito POL-G1 deve existir em verify_release_evidence.
        self.assertTrue(
            hasattr(ev, "validate_pol_g1_bundle"),
            "validate_pol_g1_bundle() ausente em scripts/verify_release_evidence.py",
        )

        # 1. Ausência de qualquer uma das 4 dimensões obrigatórias deve falhar fechado.
        for missing_dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            with self.subTest(missing_dimension=missing_dim):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                del payload["segments"][0]["dimensions"][missing_dim]
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_DIMENSION_MISSING, res["error_codes"])

        # 2. Região vazia ou não segmentada (GLOBAL/ALL) e setor inválido devem falhar fechado.
        for region_val, sector_val in (
            ("", "CNAE-6201"),
            ("GLOBAL", "CNAE-6201"),
            ("ALL", "ISIC-J62"),
            ("BR", ""),
            ("BR", "ALL"),
            ("BR", "SECTOR-999"),
        ):
            with self.subTest(region=region_val, sector=sector_val):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                payload["segments"][0]["region_code"] = region_val
                payload["segments"][0]["sector_code"] = sector_val
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_SEGMENT_INVALID, res["error_codes"])

        # 3. Lista de segmentos vazia e segmento duplicado devem falhar fechado.
        empty_seg_payload = self._make_pol_g1_payload(segments=[])
        empty_signed, pubkey_hex = self._sign_pol_g1_ed25519(empty_seg_payload)
        res_empty = ev.verify_evidence_bundle(
            empty_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_empty["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_SEGMENT_MISSING, res_empty["error_codes"])

        dup_payload = copy.deepcopy(self._make_pol_g1_payload())
        dup_payload["segments"].append(copy.deepcopy(dup_payload["segments"][0]))
        dup_signed, pubkey_hex = self._sign_pol_g1_ed25519(dup_payload)
        res_dup = ev.verify_evidence_bundle(
            dup_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_dup["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_SEGMENT_DUPLICATE, res_dup["error_codes"])

        # 4. Placeholders em metodologia ou organização auditora devem falhar fechado.
        for bad_placeholder in ("TODO", "TBD", "N/A", "placeholder", "xxx"):
            with self.subTest(placeholder=bad_placeholder):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                payload["segments"][0]["methodology_ref"] = bad_placeholder
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN, res["error_codes"])

        # 5. Soma de participações > 10000 bps e dimensão fora do intervalo [0, 10000] devem falhar fechado.
        sum_payload = copy.deepcopy(self._make_pol_g1_payload())
        sum_payload["segments"][0]["participant_shares_bps"]["compute_control_bps"] = [6000, 4001]
        sum_signed, pubkey_hex = self._sign_pol_g1_ed25519(sum_payload)
        res_sum = ev.verify_evidence_bundle(
            sum_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_sum["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_BPS_SUM_EXCEEDED, res_sum["error_codes"])

        oor_payload = copy.deepcopy(self._make_pol_g1_payload())
        oor_payload["segments"][0]["dimensions"]["data_control_bps"] = 10001
        oor_signed, pubkey_hex = self._sign_pol_g1_ed25519(oor_payload)
        res_oor = ev.verify_evidence_bundle(
            oor_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_oor["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_BPS_OUT_OF_RANGE, res_oor["error_codes"])

        # 6. Limiar de concentração excedido (dimensão ou HHI) deve falhar fechado.
        thresh_payload = copy.deepcopy(self._make_pol_g1_payload())
        thresh_payload["segments"][0]["dimensions"]["market_share_bps"] = 2600
        thresh_payload["segments"][0]["participant_shares_bps"]["market_share_bps"] = [
            2600,
            2400,
            2500,
            2500,
        ]
        thresh_signed, pubkey_hex = self._sign_pol_g1_ed25519(thresh_payload)
        res_thresh = ev.verify_evidence_bundle(
            thresh_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_thresh["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_THRESHOLD_EXCEEDED, res_thresh["error_codes"])

        # 7. Propriedade extra em objeto fechado deve falhar fechado.
        extra_payload = copy.deepcopy(self._make_pol_g1_payload())
        extra_payload["segments"][0]["unexpected_field"] = 123
        extra_signed, pubkey_hex = self._sign_pol_g1_ed25519(extra_payload)
        res_extra = ev.verify_evidence_bundle(
            extra_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_extra["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES, res_extra["error_codes"])

        # 8. Assinatura Ed25519 inválida e trusted_base_manifest ausente devem falhar fechado.
        bad_sig_signed, pubkey_hex = self._sign_pol_g1_ed25519(self._make_pol_g1_payload())
        bad_sig_signed["signature"]["signature_hex"] = "ab" * 64
        res_bad_sig = ev.verify_evidence_bundle(
            bad_sig_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_bad_sig["ok"])
        self.assertIn(ev.EVIDENCE_SIGNATURE_CRYPTO_INVALID, res_bad_sig["error_codes"])

        no_tcb_payload = copy.deepcopy(self._make_pol_g1_payload())
        del no_tcb_payload["trusted_base_manifest"]
        no_tcb_signed, pubkey_hex = self._sign_pol_g1_ed25519(no_tcb_payload)
        res_no_tcb = ev.verify_evidence_bundle(
            no_tcb_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertFalse(res_no_tcb["ok"])
        self.assertIn(rgc.EVIDENCE_TCB_MANIFEST_MISSING, res_no_tcb["error_codes"])

    def test_pol_g1_accepts_signed_regional_sector_concentration_bundle(self) -> None:
        import copy
        import unicodedata

        payload = self._make_pol_g1_payload()
        signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)

        res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex})
        self.assertTrue(res["ok"], msg=res["errors"])
        self.assertEqual(res["gate"], rgc.POL_G1_GATE_CODE)
        self.assertEqual(res["gate_id"], rgc.GATE_ID_POL_G1)
        self.assertEqual(res["schema"], rgc.SCHEMA_POL_G1)
        self.assertTrue(res["trusted_base_manifest_verified"])

        # Canonicalização determinística UTF-8 -> NFC -> JCS preserva assinatura Ed25519 entre NFC e NFD.
        nfc_org = unicodedata.normalize("NFC", "Instituto de Concorrência e Regulação")
        nfd_org = unicodedata.normalize("NFD", "Instituto de Concorrência e Regulação")
        self.assertNotEqual(nfc_org, nfd_org)

        payload_nfc = copy.deepcopy(payload)
        payload_nfc["auditor_org"] = nfc_org
        payload_nfd = copy.deepcopy(payload)
        payload_nfd["auditor_org"] = nfd_org

        signed_nfc, pubkey_nfc = self._sign_pol_g1_ed25519(payload_nfc)
        signed_nfd = copy.deepcopy(payload_nfd)
        signed_nfd["signature"] = copy.deepcopy(signed_nfc["signature"])

        self.assertEqual(
            ev.compute_canonical_payload_sha256(payload_nfc),
            ev.compute_canonical_payload_sha256(payload_nfd),
        )
        res_nfd = ev.verify_evidence_bundle(
            signed_nfd, trusted_pubkeys={"acme-kms-key-01": pubkey_nfc}
        )
        self.assertTrue(res_nfd["ok"], msg=res_nfd["errors"])

    def test_pol_g1_rust_python_allowlist_parity(self) -> None:
        test_pol_g1_rust_python_allowlist_parity_rejects_global_and_na()

    def test_pol_g1_rejects_zero_dimension_not_in_participant_shares(self) -> None:
        """Falha fechado quando dimensions[dim] == 0 ou hhi_bps == 0 (fora de 1..=10000 bps)."""
        import copy

        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            with self.subTest(dimension=dim):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                seg = payload["segments"][0]
                seg["dimensions"][dim] = 0
                seg["participant_shares_bps"][dim] = [3000, 1750, 1750, 1750, 1750]
                seg["hhi_bps"] = max(
                    ev._compute_pol_g1_hhi_bps(shares)
                    for shares in seg["participant_shares_bps"].values()
                )
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_BPS_OUT_OF_RANGE, res["error_codes"])

        zero_hhi_payload = copy.deepcopy(self._make_pol_g1_payload())
        zero_hhi_payload["segments"][0]["hhi_bps"] = 0
        signed_hhi, pubkey_hhi = self._sign_pol_g1_ed25519(zero_hhi_payload)
        res_hhi = ev.verify_evidence_bundle(
            signed_hhi, trusted_pubkeys={"acme-kms-key-01": pubkey_hhi}
        )
        self.assertFalse(res_hhi["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_BPS_OUT_OF_RANGE, res_hhi["error_codes"])

    def test_pol_g1_rejects_dimension_below_max_participant_share(self) -> None:
        """Falha fechado com POL_G1_HHI_MISMATCH quando dimensions[dim] != max(participant_shares_bps[dim])."""
        import copy

        schema_dir = ROOT / "schemas" / "release-evidence"
        schema_doc = json.loads(
            (schema_dir / "political-economy-concentration.v1.schema.json").read_text(
                encoding="utf-8"
            )
        )
        seg_props = schema_doc["properties"]["segments"]["items"]["properties"]
        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            self.assertEqual(
                seg_props["dimensions"]["properties"][dim],
                {"$ref": "#/$defs/positive_bps_value"},
            )
        self.assertEqual(seg_props["hhi_bps"], {"$ref": "#/$defs/positive_bps_value"})

        # 1. Para cada dimensão, declarar participante minoritário presente em participant_shares_bps deve falhar.
        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            with self.subTest(dimension=dim):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                seg = payload["segments"][0]
                minority_share = min(seg["participant_shares_bps"][dim])
                self.assertLess(minority_share, max(seg["participant_shares_bps"][dim]))
                seg["dimensions"][dim] = minority_share
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G1_HHI_MISMATCH, res["error_codes"])

        # 2. Sondas adversariais: ator dominante (> threshold) mascarado por ator minoritário com HHI <= 2500.
        for probe_name, shares, declared in (
            ("probe1_dominant_4500_declared_550", [4500] + [550] * 10, 550),
            ("probe2_dominant_4200_declared_1", [4200, 1000, 1000, 1000, 1000, 1000, 799, 1], 1),
        ):
            with self.subTest(probe=probe_name):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                seg = payload["segments"][0]
                seg["participant_shares_bps"]["market_share_bps"] = shares
                seg["dimensions"]["market_share_bps"] = declared
                seg["hhi_bps"] = max(
                    ev._compute_pol_g1_hhi_bps(s) for s in seg["participant_shares_bps"].values()
                )
                self.assertLessEqual(seg["hhi_bps"], payload["thresholds_bps"]["max_hhi_bps"])
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G1_HHI_MISMATCH, res["error_codes"])

    def test_pol_g1_rejects_zero_bps_ghost_participant_share(self) -> None:
        """Falha fechado quando participant_shares_bps[dim] injeta participante fantasma com 0 bps."""
        import copy

        schema_dir = ROOT / "schemas" / "release-evidence"
        schema_doc = json.loads(
            (schema_dir / "political-economy-concentration.v1.schema.json").read_text(
                encoding="utf-8"
            )
        )
        tcb_schema = json.loads(
            (schema_dir / "trusted-base-manifest.v1.schema.json").read_text(encoding="utf-8")
        )
        sig_schema = json.loads(
            (schema_dir / "signature-envelope.v1.schema.json").read_text(encoding="utf-8")
        )

        # Validação estrutural do contrato Draft 2020-12 (sempre ativa, inclusive em stdlib).
        defs = schema_doc.get("$defs", {})
        self.assertEqual(
            defs.get("positive_bps_value"),
            {"type": "integer", "minimum": 1, "maximum": 10000},
        )
        self.assertEqual(
            defs.get("bps_share_list", {}).get("items"),
            {"$ref": "#/$defs/positive_bps_value"},
        )

        validator = None
        validation_error_cls = None
        try:
            import jsonschema
            import referencing
            import referencing.jsonschema

            resources = [
                (
                    doc["$id"],
                    referencing.Resource.from_contents(
                        doc, default_specification=referencing.jsonschema.DRAFT202012
                    ),
                )
                for doc in (tcb_schema, sig_schema, schema_doc)
            ]
            registry = referencing.Registry().with_resources(resources)
            jsonschema.Draft202012Validator.check_schema(schema_doc)
            validator = jsonschema.Draft202012Validator(schema_doc, registry=registry)
            validation_error_cls = jsonschema.ValidationError
        except ImportError:
            pass

        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            with self.subTest(dimension=dim):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                seg = payload["segments"][0]
                seg["participant_shares_bps"][dim] = [4000, 1500, 1500, 1500, 1500, 0]
                seg["dimensions"][dim] = 0
                seg["hhi_bps"] = 2500
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)

                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_BPS_OUT_OF_RANGE, res["error_codes"])

                if validator is not None and validation_error_cls is not None:
                    with self.assertRaises(validation_error_cls):
                        validator.validate(signed)

    def test_pol_g1_rejects_dominant_actor_exceeding_threshold_when_minority_declared(
        self,
    ) -> None:
        """Falha fechado quando participante dominante excede limiar mesmo com ator minoritário declarado."""
        import copy

        dominant_shares = [4500] + [550] * 10
        self.assertEqual(sum(dominant_shares), 10000)
        self.assertEqual(ev._compute_pol_g1_hhi_bps(dominant_shares), 2328)

        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            with self.subTest(dimension=dim):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                seg = payload["segments"][0]
                seg["participant_shares_bps"][dim] = list(dominant_shares)
                seg["dimensions"][dim] = 550
                seg["hhi_bps"] = max(
                    ev._compute_pol_g1_hhi_bps(shares)
                    for shares in seg["participant_shares_bps"].values()
                )
                self.assertEqual(seg["hhi_bps"], 2328)
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)

                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_THRESHOLD_EXCEEDED, res["error_codes"])
                self.assertTrue(
                    any(
                        err["code"] == rgc.EVIDENCE_POL_G1_THRESHOLD_EXCEEDED
                        and err["field"] == f"segments[0].participant_shares_bps.{dim}"
                        for err in res["errors"]
                    ),
                    msg=f"Esperado EVIDENCE_POL_G1_THRESHOLD_EXCEEDED em segments[0].participant_shares_bps.{dim}, obtido {res['errors']!r}",
                )

    def test_pol_g1_rejects_whitespace_padded_region_and_sector(self) -> None:
        """Falha fechado quando region_code ou sector_code possui espaços, tabs ou quebras de linha nas bordas."""
        import copy

        for padded_region in ("  BR  ", "\tBR", "BR\n"):
            with self.subTest(region_code=padded_region):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                payload["segments"][0]["region_code"] = padded_region
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_SEGMENT_INVALID, res["error_codes"])

        for padded_sector in ("\tCNAE-6201\n", "  CNAE-6201  ", "ISIC-J62\n"):
            with self.subTest(sector_code=padded_sector):
                payload = copy.deepcopy(self._make_pol_g1_payload())
                payload["segments"][0]["sector_code"] = padded_sector
                signed, pubkey_hex = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(
                    signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
                )
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G1_SEGMENT_INVALID, res["error_codes"])

    def test_pol_g2_rejects_missing_instrument_or_dimension(self) -> None:
        test_pol_g2_canonical_schema_enforces_four_dimensions_f0_i08_and_tcb()

    def test_pol_g2_rejects_legacy_schema_and_requires_tcb(self) -> None:
        test_pol_g2_rejects_legacy_schema_and_requires_tcb()

    @staticmethod
    def _make_pol_g3_payload(**overrides: object) -> dict:
        payload: dict = {
            "schema": rgc.SCHEMA_POL_G3,
            "authority": False,
            "gate": rgc.GATE_POL_G3,
            "release_tag": "v0.1.0-rc.1",
            "commit_sha": COMMIT_SHA,
            "ci_run_id": "99887773",
            "synthetic": False,
            "human_skill_atrophy": {
                "gate_id": rgc.GATE_POL_G3,
                "task_domain": "logical_reasoning",
                "cohort_size": 40,
                "exposure_window_days": 90,
                "baseline_unassisted_score": 0.820,
                "post_exposure_unassisted_score": 0.815,
                "delta_bps": -50,
                "confidence_interval_bps": {
                    "lower_bps": -160,
                    "upper_bps": 60,
                    "confidence_level": 0.95,
                },
                "max_allowed_regression_bps": 250,
                "verdict": "PASS",
                "reason_code": "OK",
                "audit_digest": "",
            },
            "residual_claims": {
                "model": [
                    {
                        "holder_id": "arkhe-foundation",
                        "jurisdiction": "BR",
                        "legal_basis": "estatuto-social-art-4",
                        "control_share_bps": 6000,
                    },
                    {
                        "holder_id": "public-research-trust",
                        "jurisdiction": "EU",
                        "legal_basis": "public-mandate-2026",
                        "control_share_bps": 4000,
                    },
                ],
                "compute": [
                    {
                        "holder_id": "sovereign-compute-coop",
                        "jurisdiction": "BR",
                        "legal_basis": "contrato-infra-2026",
                        "control_share_bps": 10000,
                    }
                ],
                "data": [
                    {
                        "holder_id": "data-stewards-guild",
                        "jurisdiction": "BR",
                        "legal_basis": "lgpd-fiduciario-v1",
                        "control_share_bps": 10000,
                    }
                ],
                "total_control_share_bps": 10000,
                "audit_digest": "",
            },
            "executed_at_utc": "2026-12-24T12:00:00Z",
            "trusted_base_manifest": {
                "schema": rgc.TRUSTED_BASE_MANIFEST_SCHEMA,
                "gate_id": rgc.GATE_ID_POL_G3,
                "source_hash": VALID_SHA256,
                "binary_hash": VALID_ATTESTATION_DIGEST,
                "proof_hash": VALID_SHA256,
                "compiler_version": "python-3.12.3",
                "trusted_keys": [
                    {
                        "key_id": "acme-kms-key-01",
                        "algorithm": "ed25519",
                        "public_key_sha256": VALID_SHA256,
                    }
                ],
                "tau_classification": "DERIVADO",
            },
        }
        payload["human_skill_atrophy"]["audit_digest"] = rgc.compute_pol_g3_atrophy_audit_digest(
            payload["human_skill_atrophy"]
        )
        payload["residual_claims"]["audit_digest"] = (
            rgc.compute_pol_g3_residual_claims_audit_digest(payload["residual_claims"])
        )
        payload.update(overrides)
        return payload

    def test_pol_g3_bundle_valid_and_fail_closed_invariants(self) -> None:
        import copy

        # 1. Schema canônico do PR #2111 permanece íntegro e alinhado 1:1 às constantes contratuais.
        schema_doc = rgc.load_pol_g3_schema(ROOT)
        self.assertEqual(schema_doc["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIs(schema_doc["additionalProperties"], False)
        self.assertEqual(schema_doc["properties"]["schema"]["const"], rgc.SCHEMA_POL_G3)
        self.assertEqual(schema_doc["properties"]["gate"]["const"], rgc.GATE_POL_G3)

        # 2. Bundle POL-G3 válido (formato human_parity_runner.py + compliance_card.rs) passa offline.
        valid_signed, pubkey_hex = self._sign_pol_g1_ed25519(self._make_pol_g3_payload())
        res_ok = ev.verify_evidence_bundle(
            valid_signed, trusted_pubkeys={"acme-kms-key-01": pubkey_hex}
        )
        self.assertTrue(res_ok["ok"], msg=res_ok["errors"])
        self.assertEqual(res_ok["gate"], rgc.GATE_POL_G3)
        self.assertEqual(res_ok["gate_id"], rgc.GATE_ID_POL_G3)
        self.assertEqual(res_ok["schema"], rgc.SCHEMA_POL_G3)
        self.assertTrue(res_ok["trusted_base_manifest_verified"])

        # 3. cohort_size < 20 falha fechado.
        small_cohort = self._make_pol_g3_payload()
        small_cohort["human_skill_atrophy"]["cohort_size"] = rgc.POL_G3_MIN_COHORT_SIZE - 1
        signed_small, pk = self._sign_pol_g1_ed25519(small_cohort)
        res_small = ev.verify_evidence_bundle(signed_small, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_small["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G3_COHORT_INSUFFICIENT, res_small["error_codes"])

        # 4. Ausência de delta_bps ou audit_digest em human_skill_atrophy falha fechado.
        for missing_field in ("delta_bps", "audit_digest"):
            with self.subTest(missing_atrophy_field=missing_field):
                payload = self._make_pol_g3_payload()
                del payload["human_skill_atrophy"][missing_field]
                signed, pk = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pk})
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G3_ATROPHY_INVALID, res["error_codes"])

        # 5. verdict='FAIL' em human_skill_atrophy falha fechado.
        failed_atrophy = self._make_pol_g3_payload()
        failed_atrophy["human_skill_atrophy"]["verdict"] = "FAIL"
        failed_atrophy["human_skill_atrophy"]["reason_code"] = "ATROPHY_THRESHOLD_EXCEEDED"
        signed_fail, pk = self._sign_pol_g1_ed25519(failed_atrophy)
        res_fail = ev.verify_evidence_bundle(signed_fail, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_fail["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G3_ATROPHY_FAILED, res_fail["error_codes"])

        # 6. Soma de residual_claims != 10_000 bps em qualquer classe de ativo falha fechado.
        for asset_class in rgc.POL_G3_REQUIRED_ASSET_CLASSES:
            with self.subTest(bad_sum_asset=asset_class):
                payload = self._make_pol_g3_payload()
                payload["residual_claims"][asset_class][0]["control_share_bps"] -= 1
                signed, pk = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pk})
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G3_RESIDUAL_CLAIMS_SUM_MISMATCH, res["error_codes"])

        # 7. Classe de ativo obrigatória ausente falha fechado.
        for asset_class in rgc.POL_G3_REQUIRED_ASSET_CLASSES:
            with self.subTest(missing_asset=asset_class):
                payload = self._make_pol_g3_payload()
                del payload["residual_claims"][asset_class]
                signed, pk = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pk})
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_POL_G3_RESIDUAL_CLAIMS_MISSING, res["error_codes"])

        # 8. trusted_base_manifest ausente ou vazio falha fechado.
        for bad_tcb in (None, {}):
            with self.subTest(bad_tcb=bad_tcb):
                payload = copy.deepcopy(self._make_pol_g3_payload())
                if bad_tcb is None:
                    del payload["trusted_base_manifest"]
                else:
                    payload["trusted_base_manifest"] = bad_tcb
                signed, pk = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pk})
                self.assertFalse(res["ok"])
                self.assertIn(rgc.EVIDENCE_TCB_MANIFEST_MISSING, res["error_codes"])

        # 9. gate divergente e propriedade extra falham fechado.
        bad_gate = self._make_pol_g3_payload(gate="political_economy_pol_g3", unexpected_field=1)
        signed_bad_gate, pk = self._sign_pol_g1_ed25519(bad_gate)
        res_bad_gate = ev.verify_evidence_bundle(
            signed_bad_gate, trusted_pubkeys={"acme-kms-key-01": pk}
        )
        self.assertFalse(res_bad_gate["ok"])
        self.assertIn("EVIDENCE_GATE_MISMATCH", res_bad_gate["error_codes"])
        self.assertIn(rgc.EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES, res_bad_gate["error_codes"])

        # 10. Autoassinatura por rafael-arkhe falha fechado (exige assinante independente).
        self_signed, pk = self._sign_pol_g1_ed25519(
            self._make_pol_g3_payload(), signer_identity="rafael-arkhe"
        )
        res_self = ev.verify_evidence_bundle(self_signed, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_self["ok"])
        self.assertIn("EVIDENCE_INDEPENDENCE_VIOLATION", res_self["error_codes"])

    def test_pol_g3_rejects_forged_pass_under_atrophy(self) -> None:
        """Rejeita PASS forjado sob atrofia real, delta_bps adulterado e IC inconsistente."""
        # 1. Atrofia estatisticamente significativa (delta=-650 bps, IC [-820, -480], max_reg=250)
        #    com verdict='PASS' forjado e digest recomputado para tentar burlar o verificador.
        forged_pass = self._make_pol_g3_payload()
        atrophy = forged_pass["human_skill_atrophy"]
        atrophy["baseline_unassisted_score"] = 0.845
        atrophy["post_exposure_unassisted_score"] = 0.780
        atrophy["delta_bps"] = -650
        atrophy["confidence_interval_bps"] = {
            "lower_bps": -820,
            "upper_bps": -480,
            "confidence_level": 0.95,
        }
        atrophy["max_allowed_regression_bps"] = 250
        atrophy["verdict"] = "PASS"
        atrophy["reason_code"] = "OK"
        atrophy["audit_digest"] = rgc.compute_pol_g3_atrophy_audit_digest(atrophy)

        signed_forged, pk = self._sign_pol_g1_ed25519(forged_pass)
        res_forged = ev.verify_evidence_bundle(
            signed_forged, trusted_pubkeys={"acme-kms-key-01": pk}
        )
        self.assertFalse(res_forged["ok"])
        self.assertIn(rgc.POL_G3_VERDICT_MISMATCH, res_forged["error_codes"])

        # 2. delta_bps adulterado em relação a (post - baseline) * 10_000 (ROUND_HALF_UP).
        tampered_delta = self._make_pol_g3_payload()
        tampered_atrophy = tampered_delta["human_skill_atrophy"]
        tampered_atrophy["delta_bps"] = -10  # esperado: -50 bps (0.815 - 0.820)
        tampered_atrophy["audit_digest"] = rgc.compute_pol_g3_atrophy_audit_digest(tampered_atrophy)

        signed_delta, pk = self._sign_pol_g1_ed25519(tampered_delta)
        res_delta = ev.verify_evidence_bundle(signed_delta, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_delta["ok"])
        self.assertIn(rgc.POL_G3_DELTA_MISMATCH, res_delta["error_codes"])

        # 3. Intervalo de confiança não contém delta_bps (lower_bps <= delta_bps <= upper_bps violado).
        bad_ci = self._make_pol_g3_payload()
        bad_ci_atrophy = bad_ci["human_skill_atrophy"]
        bad_ci_atrophy["confidence_interval_bps"] = {
            "lower_bps": 10,
            "upper_bps": 120,
            "confidence_level": 0.95,
        }
        bad_ci_atrophy["audit_digest"] = rgc.compute_pol_g3_atrophy_audit_digest(bad_ci_atrophy)

        signed_ci, pk = self._sign_pol_g1_ed25519(bad_ci)
        res_ci = ev.verify_evidence_bundle(signed_ci, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertFalse(res_ci["ok"])
        self.assertIn(rgc.POL_G3_CI_BOUNDS_INVALID, res_ci["error_codes"])

    def test_pol_g3_rejects_mismatched_audit_digests(self) -> None:
        """Rejeita audit_digest divergente em human_skill_atrophy e residual_claims."""
        # 1. human_skill_atrophy.audit_digest não corresponde ao SHA-256 canônico UTF-8 -> NFC -> JCS.
        bad_atrophy_digest = self._make_pol_g3_payload()
        bad_atrophy_digest["human_skill_atrophy"]["audit_digest"] = VALID_SHA256
        signed_atrophy, pk = self._sign_pol_g1_ed25519(bad_atrophy_digest)
        res_atrophy = ev.verify_evidence_bundle(
            signed_atrophy, trusted_pubkeys={"acme-kms-key-01": pk}
        )
        self.assertFalse(res_atrophy["ok"])
        self.assertIn(rgc.POL_G3_AUDIT_DIGEST_MISMATCH, res_atrophy["error_codes"])

        # 2. residual_claims.audit_digest não corresponde ao SHA-256 canônico (compliance_card.rs).
        bad_residual_digest = self._make_pol_g3_payload()
        bad_residual_digest["residual_claims"]["audit_digest"] = VALID_ATTESTATION_DIGEST
        signed_residual, pk = self._sign_pol_g1_ed25519(bad_residual_digest)
        res_residual = ev.verify_evidence_bundle(
            signed_residual, trusted_pubkeys={"acme-kms-key-01": pk}
        )
        self.assertFalse(res_residual["ok"])
        self.assertIn(rgc.POL_G3_AUDIT_DIGEST_MISMATCH, res_residual["error_codes"])

    def test_pol_g3_rejects_duplicate_residual_claim_holder_id(self) -> None:
        """Rejeita holder_id duplicado dentro da mesma classe de ativo em residual_claims."""
        for asset_class in rgc.POL_G3_REQUIRED_ASSET_CLASSES:
            with self.subTest(duplicate_holder_asset=asset_class):
                payload = self._make_pol_g3_payload()
                payload["residual_claims"][asset_class] = [
                    {
                        "holder_id": "arkhe-foundation",
                        "jurisdiction": "BR",
                        "legal_basis": "estatuto-social-art-4",
                        "control_share_bps": 6000,
                    },
                    {
                        "holder_id": " arkhe-foundation ",
                        "jurisdiction": "EU",
                        "legal_basis": "public-mandate-2026",
                        "control_share_bps": 4000,
                    },
                ]
                payload["residual_claims"]["audit_digest"] = (
                    rgc.compute_pol_g3_residual_claims_audit_digest(payload["residual_claims"])
                )
                signed, pk = self._sign_pol_g1_ed25519(payload)
                res = ev.verify_evidence_bundle(signed, trusted_pubkeys={"acme-kms-key-01": pk})
                self.assertFalse(res["ok"])
                self.assertIn(rgc.POL_G3_DUPLICATE_HOLDER_ID, res["error_codes"])

        # Mesmo holder_id em classes de ativo distintas (model e compute) permanece válido.
        cross_class = self._make_pol_g3_payload()
        cross_class["residual_claims"]["compute"] = [
            {
                "holder_id": "arkhe-foundation",
                "jurisdiction": "BR",
                "legal_basis": "contrato-infra-2026",
                "control_share_bps": 10000,
            }
        ]
        cross_class["residual_claims"]["audit_digest"] = (
            rgc.compute_pol_g3_residual_claims_audit_digest(cross_class["residual_claims"])
        )
        signed_cross, pk = self._sign_pol_g1_ed25519(cross_class)
        res_cross = ev.verify_evidence_bundle(signed_cross, trusted_pubkeys={"acme-kms-key-01": pk})
        self.assertTrue(res_cross["ok"], msg=res_cross["errors"])

    def test_pol_g3_bundle_validates_against_draft202012_schema(self) -> None:
        """Valida bundle POL-G3 completo contra Draft 2020-12 resolvendo ./trusted-base-manifest.v1.schema.json."""
        import copy

        schema_dir = ROOT / "schemas" / "release-evidence"
        pol_g3_schema = json.loads(
            (schema_dir / "political-economy-pol-g3.v1.schema.json").read_text(encoding="utf-8")
        )
        tcb_ref = pol_g3_schema["properties"]["trusted_base_manifest"]["$ref"]
        sig_ref = pol_g3_schema["properties"]["signature"]["$ref"]
        self.assertEqual(tcb_ref, "./trusted-base-manifest.v1.schema.json")
        self.assertEqual(sig_ref, "./signature-envelope.v1.schema.json")

        tcb_schema = json.loads((schema_dir / tcb_ref).resolve().read_text(encoding="utf-8"))
        sig_schema = json.loads((schema_dir / sig_ref).resolve().read_text(encoding="utf-8"))
        self.assertEqual(pol_g3_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(tcb_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(sig_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

        valid_signed, _ = self._sign_pol_g1_ed25519(self._make_pol_g3_payload())

        # Validação completa Draft 2020-12 com resolução offline de $ref quando jsonschema estiver disponível.
        try:
            import jsonschema  # type: ignore[import-untyped]
            from referencing import Registry, Resource  # type: ignore[import-untyped]
            from referencing.jsonschema import DRAFT202012  # type: ignore[import-untyped]
        except ImportError:
            jsonschema = None

        if jsonschema is not None:
            jsonschema.Draft202012Validator.check_schema(pol_g3_schema)
            jsonschema.Draft202012Validator.check_schema(tcb_schema)
            jsonschema.Draft202012Validator.check_schema(sig_schema)

            registry = Registry()
            for schema_path in sorted(schema_dir.glob("*.json")):
                doc = json.loads(schema_path.read_text(encoding="utf-8"))
                resource = Resource.from_contents(doc, default_specification=DRAFT202012)
                schema_id = doc.get("$id")
                if isinstance(schema_id, str) and schema_id:
                    registry = registry.with_resource(schema_id, resource)

            validator = jsonschema.Draft202012Validator(pol_g3_schema, registry=registry)
            validator.validate(valid_signed)

            # Caso negativo: gate_id fora da enum em trusted-base-manifest.v1.schema.json deve falhar.
            invalid_gate = copy.deepcopy(valid_signed)
            invalid_gate["trusted_base_manifest"]["gate_id"] = "POL-G999"
            with self.assertRaises(jsonschema.ValidationError):
                validator.validate(invalid_gate)

        # Validação fail-closed independente de biblioteca externa (também ativa em CI stdlib-only).
        tcb_payload = valid_signed["trusted_base_manifest"]
        tcb_gate_enum = tcb_schema["properties"]["gate_id"]["enum"]
        self.assertIn(
            tcb_payload["gate_id"],
            tcb_gate_enum,
            msg=(
                f"gate_id {tcb_payload['gate_id']!r} ausente na enum de "
                f"trusted-base-manifest.v1.schema.json: {tcb_gate_enum}"
            ),
        )
        self.assertEqual(tcb_payload["schema"], tcb_schema["properties"]["schema"]["const"])
        self.assertTrue(set(tcb_schema["required"]).issubset(tcb_payload.keys()))
        self.assertTrue(set(tcb_payload.keys()).issubset(tcb_schema["properties"].keys()))

        sig_payload = valid_signed["signature"]
        self.assertEqual(sig_payload["schema"], sig_schema["properties"]["schema"]["const"])
        self.assertTrue(set(sig_schema["required"]).issubset(sig_payload.keys()))
        self.assertTrue(set(sig_payload.keys()).issubset(sig_schema["properties"].keys()))

    def test_all_ledger_gates_includes_pol_g1_g2_g3(self) -> None:
        self.assertIn(rgc.POL_G1_GATE_CODE, ev.ALL_LEDGER_GATES)
        self.assertIn(rgc.GATE_POL_G2, ev.ALL_LEDGER_GATES)
        self.assertIn(rgc.GATE_POL_G3, ev.ALL_LEDGER_GATES)
        self.assertEqual(ev.ALL_LEDGER_GATES, rgc.ALL_LEDGER_GATES)
        self.assertEqual(ev.SUPPORTED_SCHEMAS[rgc.POL_G2_OBSERVATION_SCHEMA], rgc.GATE_POL_G2)
        self.assertNotIn("arkhe-evidence-political-economy-regime/v1", ev.SUPPORTED_SCHEMAS)
        self.assertEqual(ev.SUPPORTED_SCHEMAS[rgc.SCHEMA_POL_G3], rgc.GATE_POL_G3)

    def test_pol_g1_g2_g3_bundles_conform_to_root_draft202012_schemas(self) -> None:
        """Valida bundles completos POL-G1/G2/G3 contra schemas raiz Draft 2020-12 e paridade de gate_id no TCB."""
        import copy

        schema_dir = ROOT / "schemas" / "release-evidence"
        tcb_schema = json.loads(
            (schema_dir / "trusted-base-manifest.v1.schema.json").read_text(encoding="utf-8")
        )
        sig_schema = json.loads(
            (schema_dir / "signature-envelope.v1.schema.json").read_text(encoding="utf-8")
        )

        tcb_gate_enum = tcb_schema["properties"]["gate_id"]["enum"]
        self.assertEqual(
            set(tcb_gate_enum),
            set(rgc.ALLOWED_TCB_GATE_IDS),
            msg=(
                "Drift entre trusted-base-manifest.v1.schema.json (properties.gate_id.enum) "
                "e release_governance_contract.ALLOWED_TCB_GATE_IDS"
            ),
        )

        signed_pol_g1, _ = self._sign_pol_g1_ed25519(self._make_pol_g1_payload())
        signed_pol_g2 = _sign_bundle(
            _make_pol_g2_payload(), signer_identity="auditor@independent-lab.org"
        )
        signed_pol_g3, _ = self._sign_pol_g1_ed25519(self._make_pol_g3_payload())

        cases = (
            ("POL-G1", "political-economy-concentration.v1.schema.json", signed_pol_g1),
            ("POL-G2", "political-economy-regime-observation.v1.schema.json", signed_pol_g2),
            ("POL-G3", "political-economy-pol-g3.v1.schema.json", signed_pol_g3),
        )

        loaded_root_schemas: dict[str, dict] = {}
        for gate_label, schema_name, bundle in cases:
            schema_doc = json.loads((schema_dir / schema_name).read_text(encoding="utf-8"))
            loaded_root_schemas[schema_name] = schema_doc
            with self.subTest(gate=gate_label, check="refs_and_tcb_enum"):
                self.assertEqual(
                    schema_doc["properties"]["trusted_base_manifest"],
                    {"$ref": "./trusted-base-manifest.v1.schema.json"},
                )
                self.assertEqual(
                    schema_doc["properties"]["signature"],
                    {"$ref": "./signature-envelope.v1.schema.json"},
                )
                self.assertIn(bundle["trusted_base_manifest"]["gate_id"], tcb_gate_enum)

        # Contrato POL-G1 Draft 2020-12 e verificador devem rejeitar 0 bps em hhi_bps e dimensions.*.
        pol_g1_schema = loaded_root_schemas["political-economy-concentration.v1.schema.json"]
        pol_g1_seg_props = pol_g1_schema["properties"]["segments"]["items"]["properties"]
        self.assertEqual(pol_g1_seg_props["hhi_bps"], {"$ref": "#/$defs/positive_bps_value"})
        for dim in rgc.POL_G1_REQUIRED_DIMENSIONS:
            self.assertEqual(
                pol_g1_seg_props["dimensions"]["properties"][dim],
                {"$ref": "#/$defs/positive_bps_value"},
            )

        zero_hhi_payload = copy.deepcopy(self._make_pol_g1_payload())
        zero_hhi_payload["segments"][0]["hhi_bps"] = 0
        zero_hhi_signed, zero_hhi_pubkey = self._sign_pol_g1_ed25519(zero_hhi_payload)
        res_zero_hhi = ev.verify_evidence_bundle(
            zero_hhi_signed, trusted_pubkeys={"acme-kms-key-01": zero_hhi_pubkey}
        )
        self.assertFalse(res_zero_hhi["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_BPS_OUT_OF_RANGE, res_zero_hhi["error_codes"])

        zero_dim_payload = copy.deepcopy(self._make_pol_g1_payload())
        zero_dim_payload["segments"][0]["dimensions"]["market_share_bps"] = 0
        zero_dim_signed, zero_dim_pubkey = self._sign_pol_g1_ed25519(zero_dim_payload)
        res_zero_dim = ev.verify_evidence_bundle(
            zero_dim_signed, trusted_pubkeys={"acme-kms-key-01": zero_dim_pubkey}
        )
        self.assertFalse(res_zero_dim["ok"])
        self.assertIn(rgc.EVIDENCE_POL_G1_BPS_OUT_OF_RANGE, res_zero_dim["error_codes"])

        try:
            import jsonschema
            import referencing
            import referencing.jsonschema
        except ImportError:
            return

        resources = [
            (
                doc["$id"],
                referencing.Resource.from_contents(
                    doc, default_specification=referencing.jsonschema.DRAFT202012
                ),
            )
            for doc in (tcb_schema, sig_schema, *loaded_root_schemas.values())
        ]
        registry = referencing.Registry().with_resources(resources)

        for gate_label, schema_name, bundle in cases:
            schema_doc = loaded_root_schemas[schema_name]
            with self.subTest(gate=gate_label, check="draft202012_root_validation"):
                jsonschema.Draft202012Validator.check_schema(schema_doc)
                validator = jsonschema.Draft202012Validator(schema_doc, registry=registry)
                validator.validate(bundle)

                tampered = copy.deepcopy(bundle)
                tampered["trusted_base_manifest"]["gate_id"] = "POL-G99-INVALID"
                with self.assertRaises(jsonschema.ValidationError):
                    validator.validate(tampered)

        pol_g1_validator = jsonschema.Draft202012Validator(pol_g1_schema, registry=registry)
        with self.subTest(gate="POL-G1", check="draft202012_rejects_zero_hhi_bps"):
            with self.assertRaises(jsonschema.ValidationError):
                pol_g1_validator.validate(zero_hhi_signed)
        with self.subTest(gate="POL-G1", check="draft202012_rejects_zero_market_share_bps"):
            with self.assertRaises(jsonschema.ValidationError):
                pol_g1_validator.validate(zero_dim_signed)


def test_pol_g2_rejects_legacy_schema_and_requires_tcb() -> None:
    """Teste consumidor fail-closed: rejeita schema legado PR #2088 e exige trusted_base_manifest em POL-G2."""
    import copy

    # 1. Schema legado do PR #2088 não deve existir; apenas o schema canônico de observação permanece registrado.
    legacy_schema_path = (
        ROOT / "schemas" / "release-evidence" / "political-economy-regime.v1.schema.json"
    )
    assert not legacy_schema_path.exists(), f"Schema legado ainda existe: {legacy_schema_path}"

    schema_doc = rgc.load_pol_g2_schema(ROOT)
    assert schema_doc["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema_doc["additionalProperties"] is False
    assert schema_doc["properties"]["schema"]["const"] == rgc.POL_G2_OBSERVATION_SCHEMA
    assert "trusted_base_manifest" in schema_doc["required"]
    assert schema_doc["properties"]["trusted_base_manifest"] == {
        "$ref": "./trusted-base-manifest.v1.schema.json"
    }
    assert rgc.GATE_ID_POL_G2 in rgc.ALLOWED_TCB_GATE_IDS
    assert rgc.RELEASE_GATE_ID_BY_CODE[rgc.GATE_POL_G2] == rgc.GATE_ID_POL_G2

    # 2. Bundle legado do PR #2088 deve falhar fechado com EVIDENCE_SCHEMA_UNSUPPORTED.
    legacy_bundle = _sign_bundle(
        _make_pol_g2_legacy_payload(), signer_identity="auditor@independent-lab.org"
    )
    res_legacy = ev.verify_evidence_bundle(legacy_bundle)
    assert res_legacy["ok"] is False
    assert "EVIDENCE_SCHEMA_UNSUPPORTED" in res_legacy["error_codes"]
    assert not hasattr(ev, "_validate_pol_g2_bundle")

    # 3. Bundle canônico POL-G2 válido com trusted_base_manifest passa verificação offline sem acoplar viability_observatory.
    valid_bundle = _sign_bundle(
        _make_pol_g2_payload(), signer_identity="auditor@independent-lab.org"
    )
    res_ok = ev.verify_evidence_bundle(valid_bundle)
    assert res_ok["ok"] is True, res_ok["errors"]
    assert res_ok["gate"] == rgc.GATE_POL_G2
    assert res_ok["gate_id"] == rgc.GATE_ID_POL_G2
    assert res_ok["trusted_base_manifest_verified"] is True
    assert "arkhe_runtime.viability_observatory" not in sys.modules
    verifier_source = (ROOT / "scripts" / "verify_release_evidence.py").read_text(encoding="utf-8")
    assert "viability_observatory" not in verifier_source

    with tempfile.TemporaryDirectory() as td:
        bundle_file = _write_signed_bundle(Path(td), "pol-g2.json", copy.deepcopy(valid_bundle))
        res_file = ev.verify_evidence_file(bundle_file)
        assert res_file["ok"] is True, res_file["errors"]
        assert res_file["trusted_base_manifest_verified"] is True

    # 4. Ausência de trusted_base_manifest ou objeto vazio falha fechado.
    for bad_tcb in (None, {}):
        payload = _make_pol_g2_payload()
        if bad_tcb is None:
            del payload["trusted_base_manifest"]
        else:
            payload["trusted_base_manifest"] = bad_tcb
        res_tcb = ev.verify_evidence_bundle(
            _sign_bundle(payload, signer_identity="auditor@independent-lab.org")
        )
        assert res_tcb["ok"] is False
        assert rgc.EVIDENCE_TCB_MANIFEST_MISSING in res_tcb["error_codes"]

    # 5. trusted_base_manifest com gate_id divergente ou tau_classification bloqueado falha fechado.
    wrong_gate_tcb = _make_pol_g2_payload()
    wrong_gate_tcb["trusted_base_manifest"]["gate_id"] = rgc.GATE_ID_POL_G1
    res_wrong_gate = ev.verify_evidence_bundle(
        _sign_bundle(wrong_gate_tcb, signer_identity="auditor@independent-lab.org")
    )
    assert res_wrong_gate["ok"] is False
    assert rgc.EVIDENCE_TCB_GATE_ID_MISMATCH in res_wrong_gate["error_codes"]

    blocked_tau_tcb = _make_pol_g2_payload()
    blocked_tau_tcb["trusted_base_manifest"]["tau_classification"] = "HIPÓTESE"
    res_blocked_tau = ev.verify_evidence_bundle(
        _sign_bundle(blocked_tau_tcb, signer_identity="auditor@independent-lab.org")
    )
    assert res_blocked_tau["ok"] is False
    assert rgc.EVIDENCE_TCB_TAU_BLOCKED in res_blocked_tau["error_codes"]

    # 6. Ausência de instrumento, dimensão obrigatória, forecast disfarçado, digest adulterado ou chave extra falham fechado.
    no_instrument = _make_pol_g2_payload()
    del no_instrument["measurement_instrument"]
    res_no_inst = ev.verify_evidence_bundle(
        _sign_bundle(no_instrument, signer_identity="auditor@independent-lab.org")
    )
    assert res_no_inst["ok"] is False
    assert ev.EVIDENCE_POL_G2_INSTRUMENT_INVALID in res_no_inst["error_codes"]

    no_adoption = _make_pol_g2_payload()
    del no_adoption["dimensions"]["adoption"]
    res_no_dim = ev.verify_evidence_bundle(
        _sign_bundle(no_adoption, signer_identity="auditor@independent-lab.org")
    )
    assert res_no_dim["ok"] is False
    assert ev.EVIDENCE_POL_G2_DIMENSIONS_INVALID in res_no_dim["error_codes"]

    forecast_payload = _make_pol_g2_payload(artifact_kind="forecast", counts_as_forecast=True)
    res_forecast = ev.verify_evidence_bundle(
        _sign_bundle(forecast_payload, signer_identity="auditor@independent-lab.org")
    )
    assert res_forecast["ok"] is False
    assert ev.EVIDENCE_POL_G2_FORECAST_MASQUERADE_FORBIDDEN in res_forecast["error_codes"]

    extra_prop = _make_pol_g2_payload(unexpected_field="bypass")
    res_extra = ev.verify_evidence_bundle(
        _sign_bundle(extra_prop, signer_identity="auditor@independent-lab.org")
    )
    assert res_extra["ok"] is False
    assert rgc.EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES in res_extra["error_codes"]

    self_signed = _sign_bundle(_make_pol_g2_payload(), signer_identity="rafael-arkhe")
    res_self = ev.verify_evidence_bundle(self_signed)
    assert res_self["ok"] is False
    assert "EVIDENCE_INDEPENDENCE_VIOLATION" in res_self["error_codes"]


def _extract_rust_const_str_slice(rust_path: Path, const_name: str) -> tuple[str, ...]:
    import re

    source = rust_path.read_text(encoding="utf-8")
    match = re.search(
        rf"pub const {re.escape(const_name)}:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
        source,
        flags=re.DOTALL,
    )
    assert match is not None, f"Constante {const_name} não encontrada em {rust_path}"
    return tuple(re.findall(r'"([^"]*)"', match.group(1)))


def test_pol_g1_rust_python_allowlist_parity_rejects_global_and_na() -> None:
    """Garante paridade exata de allowlist POL-G1 entre Rust e Python, rejeitando global/na e slugs livres."""
    import copy
    import re

    gov_rs = ROOT / "governance" / "arkhe-governance" / "src" / "political_economy.rs"
    obs_rs = ROOT / "probes" / "arkhe-observability" / "src" / "lib.rs"

    gov_regions = _extract_rust_const_str_slice(gov_rs, "POL_G1_ALLOWED_REGIONS")
    obs_regions = _extract_rust_const_str_slice(obs_rs, "POL_G1_ALLOWED_REGIONS")
    gov_sectors = _extract_rust_const_str_slice(gov_rs, "POL_G1_ALLOWED_SECTORS")
    obs_sectors = _extract_rust_const_str_slice(obs_rs, "POL_G1_ALLOWED_SECTORS")

    # 1. Paridade exata entre arkhe-governance (Rust), arkhe-observability (Rust) e release_governance_contract (Python).
    assert gov_regions == rgc.POL_G1_ALLOWED_REGIONS
    assert obs_regions == rgc.POL_G1_ALLOWED_REGIONS
    assert gov_sectors == rgc.POL_G1_ALLOWED_SECTORS
    assert obs_sectors == rgc.POL_G1_ALLOWED_SECTORS

    # 2. Nenhum código não segmentado ("global", "na", "001") ou slug livre pode constar nas allowlists Rust.
    for forbidden in ("global", "GLOBAL", "na", "NA", "001", "latam", "apac", "emea", "br"):
        assert forbidden not in gov_regions
        assert forbidden not in obs_regions
    for forbidden_sector in ("ai_foundation", "cloud_compute", "data_infrastructure", "healthcare"):
        assert forbidden_sector not in gov_sectors
        assert forbidden_sector not in obs_sectors

    # 3. Todo par (region, sector) aceito em Rust deve passar em validate_pol_g1_bundle (Python).
    base_payload = TestVerifyReleaseEvidence()._make_pol_g1_payload()

    for region_code in gov_regions:
        payload = copy.deepcopy(base_payload)
        payload["segments"][0]["region_code"] = region_code
        payload["segments"][0]["sector_code"] = gov_sectors[0]
        errors: list[dict[str, object]] = []
        ev.validate_pol_g1_bundle(payload, errors)
        assert errors == [], (
            f"Região Rust {region_code!r} rejeitada por validate_pol_g1_bundle: {errors}"
        )

    for sector_code in gov_sectors:
        payload = copy.deepcopy(base_payload)
        payload["segments"][0]["region_code"] = gov_regions[0]
        payload["segments"][0]["sector_code"] = sector_code
        errors = []
        ev.validate_pol_g1_bundle(payload, errors)
        assert errors == [], (
            f"Setor Rust {sector_code!r} rejeitado por validate_pol_g1_bundle: {errors}"
        )

    # 4. Códigos não segmentados ("global", "na", "001") e slugs livres falham fechado em validate_pol_g1_bundle.
    for bad_region in ("global", "GLOBAL", "na", "NA", "001", "br"):
        payload = copy.deepcopy(base_payload)
        payload["segments"][0]["region_code"] = bad_region
        errors = []
        ev.validate_pol_g1_bundle(payload, errors)
        assert any(e["code"] == rgc.EVIDENCE_POL_G1_SEGMENT_INVALID for e in errors), bad_region

    for bad_sector in ("ai_foundation", "cloud_compute", "global", "na"):
        payload = copy.deepcopy(base_payload)
        payload["segments"][0]["sector_code"] = bad_sector
        errors = []
        ev.validate_pol_g1_bundle(payload, errors)
        assert any(e["code"] == rgc.EVIDENCE_POL_G1_SEGMENT_INVALID for e in errors), bad_sector

    # 5. Fonte única de cálculo HHI: arkhe-observability delega para arkhe_governance::political_economy::compute_hhi_bps
    # sem duplicar o laço aritmético `sum_sq`.
    obs_src = obs_rs.read_text(encoding="utf-8")
    hhi_fn_match = re.search(
        r"pub fn compute_pol_g1_hhi_bps\b.*?^\}",
        obs_src,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert hhi_fn_match is not None, f"compute_pol_g1_hhi_bps não encontrada em {obs_rs}"
    hhi_fn_body = hhi_fn_match.group(0)
    assert "arkhe_governance::political_economy::compute_hhi_bps" in hhi_fn_body, (
        "compute_pol_g1_hhi_bps deve delegar para a fonte única em arkhe-governance"
    )
    assert "sum_sq" not in hhi_fn_body, (
        "compute_pol_g1_hhi_bps não deve duplicar o laço aritmético de HHI em arkhe-observability"
    )


def test_pol_g2_canonical_schema_enforces_four_dimensions_f0_i08_and_tcb() -> None:
    """Garante consolidação canônica POL-G2: rejeita legado, exige 4 dimensões, F0-I08 e TCB."""
    import copy

    # 1. Schema canônico Draft 2020-12 existe, é fechado e declara TCB + 4 dimensões + F0-I08; legado não existe.
    schema_path = ROOT / rgc.POL_G2_EVIDENCE_SCHEMA_REL
    assert schema_path.is_file(), f"Schema canônico POL-G2 ausente: {schema_path}"
    legacy_schema_path = (
        ROOT / "schemas" / "release-evidence" / "political-economy-regime.v1.schema.json"
    )
    assert not legacy_schema_path.exists(), (
        f"Schema legado POL-G2 não deve existir: {legacy_schema_path}"
    )

    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema_doc["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema_doc["additionalProperties"] is False
    assert schema_doc["properties"]["schema"]["const"] == rgc.SCHEMA_POL_G2
    assert schema_doc["properties"]["artifact_kind"]["const"] == "measurement"
    assert schema_doc["properties"]["counts_as_forecast"]["const"] is False
    assert "trusted_base_manifest" in schema_doc["required"]
    assert "measurement_instrument" in schema_doc["required"]
    assert "dimensions" in schema_doc["required"]
    assert tuple(schema_doc["properties"]["dimensions"]["required"]) == (
        "adoption",
        "employment",
        "wages",
        "concentration",
    )
    assert rgc.POL_G2_REQUIRED_DIMENSIONS == ("adoption", "employment", "wages", "concentration")
    assert rgc.GATE_ID_POL_G2 == "POL-G2"
    assert rgc.RELEASE_GATE_ID_BY_CODE[rgc.GATE_POL_G2] == rgc.GATE_ID_POL_G2
    assert rgc.GATE_ID_POL_G2 in rgc.ALLOWED_TCB_GATE_IDS

    # 2. Formato legado não é aceito em SUPPORTED_SCHEMAS nem pelo verificador offline.
    legacy_schema_id = "arkhe-evidence-political-economy-regime/v1"
    assert legacy_schema_id not in ev.SUPPORTED_SCHEMAS
    assert ev.SUPPORTED_SCHEMAS[rgc.SCHEMA_POL_G2] == rgc.GATE_POL_G2

    legacy_bundle = _sign_bundle(
        _make_pol_g2_payload(schema=legacy_schema_id),
        signer_identity="auditor@independent-lab.org",
    )
    res_legacy = ev.verify_evidence_bundle(legacy_bundle)
    assert res_legacy["ok"] is False
    assert "EVIDENCE_SCHEMA_UNSUPPORTED" in res_legacy["error_codes"]

    # 3. Bundle POL-G2 canônico válido passa verificação offline (em memória e via arquivo) com TCB verificado.
    valid_bundle = _sign_bundle(
        _make_pol_g2_payload(),
        signer_identity="auditor@independent-lab.org",
    )
    res_ok = ev.verify_evidence_bundle(valid_bundle)
    assert res_ok["ok"] is True, res_ok["errors"]
    assert res_ok["gate"] == rgc.GATE_POL_G2
    assert res_ok["trusted_base_manifest_verified"] is True
    assert "arkhe_runtime.viability_observatory" not in sys.modules
    verifier_source = (ROOT / "scripts" / "verify_release_evidence.py").read_text(encoding="utf-8")
    assert "viability_observatory" not in verifier_source

    with tempfile.TemporaryDirectory() as td:
        bundle_file = _write_signed_bundle(Path(td), "pol-g2.json", copy.deepcopy(valid_bundle))
        res_file = ev.verify_evidence_file(bundle_file)
        assert res_file["ok"] is True, res_file["errors"]

    # 4. Omissão ou gate_id divergente em trusted_base_manifest falha fechado.
    no_tcb = _make_pol_g2_payload()
    del no_tcb["trusted_base_manifest"]
    res_no_tcb = ev.verify_evidence_bundle(
        _sign_bundle(no_tcb, signer_identity="auditor@independent-lab.org")
    )
    assert res_no_tcb["ok"] is False
    assert rgc.EVIDENCE_TCB_MANIFEST_MISSING in res_no_tcb["error_codes"]

    wrong_tcb_gate = _make_pol_g2_payload(
        trusted_base_manifest=_make_tcb_manifest(rgc.GATE_ID_POL_G1)
    )
    res_wrong_tcb = ev.verify_evidence_bundle(
        _sign_bundle(wrong_tcb_gate, signer_identity="auditor@independent-lab.org")
    )
    assert res_wrong_tcb["ok"] is False
    assert rgc.EVIDENCE_TCB_GATE_ID_MISMATCH in res_wrong_tcb["error_codes"]

    # 5. Exigência estrita das 4 dimensões canônicas (adoption, employment, wages, concentration).
    for dim_name in ("adoption", "employment", "wages", "concentration"):
        payload = _make_pol_g2_payload()
        del payload["dimensions"][dim_name]
        res_missing_dim = ev.verify_evidence_bundle(
            _sign_bundle(payload, signer_identity="auditor@independent-lab.org")
        )
        assert res_missing_dim["ok"] is False
        assert ev.EVIDENCE_POL_G2_DIMENSIONS_INVALID in res_missing_dim["error_codes"]

    extra_dim_payload = _make_pol_g2_payload()
    extra_dim_payload["dimensions"]["compute_concentration"] = 0.2
    res_extra_dim = ev.verify_evidence_bundle(
        _sign_bundle(extra_dim_payload, signer_identity="auditor@independent-lab.org")
    )
    assert res_extra_dim["ok"] is False
    assert rgc.EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES in res_extra_dim["error_codes"]

    # 6. F0-I08: forecast disfarçado como observação de regime econômico falha fechado.
    forecast_payload = _make_pol_g2_payload(artifact_kind="forecast", counts_as_forecast=True)
    res_forecast = ev.verify_evidence_bundle(
        _sign_bundle(forecast_payload, signer_identity="auditor@independent-lab.org")
    )
    assert res_forecast["ok"] is False
    assert ev.EVIDENCE_POL_G2_FORECAST_MASQUERADE_FORBIDDEN in res_forecast["error_codes"]

    # 7. Ausência de measurement_instrument e observation_digest adulterado falham fechado.
    no_instrument = _make_pol_g2_payload()
    del no_instrument["measurement_instrument"]
    res_no_inst = ev.verify_evidence_bundle(
        _sign_bundle(no_instrument, signer_identity="auditor@independent-lab.org")
    )
    assert res_no_inst["ok"] is False
    assert ev.EVIDENCE_POL_G2_INSTRUMENT_INVALID in res_no_inst["error_codes"]

    tampered_digest = _make_pol_g2_payload(observation_digest="f" * 64)
    res_tampered = ev.verify_evidence_bundle(
        _sign_bundle(tampered_digest, signer_identity="auditor@independent-lab.org")
    )
    assert res_tampered["ok"] is False
    assert ev.EVIDENCE_POL_G2_DIGEST_INVALID in res_tampered["error_codes"]


if __name__ == "__main__":
    unittest.main()
