"""Unit tests for scripts/verify_release_evidence.py and release evidence schemas."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
VALID_SIG_HEX = "ab" * 64


def _sign_bundle(
    payload: dict,
    *,
    signer_identity: str = "external-verifier@acme.example",
    scheme: str = "cosign-oidc-bundle-v0.3",
    cosign_bundle_path: str | None = None,
) -> dict:
    bundle = dict(payload)
    digest = ev.compute_canonical_payload_sha256(bundle)
    sig: dict = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": scheme,
        "payload_sha256": digest,
        "signer_identity": signer_identity,
        "signed_at_utc": "2026-12-12T12:00:00Z",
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
        sig["signature_hex"] = VALID_SIG_HEX
    bundle["signature"] = sig
    return bundle


def _make_m1_payload(**overrides) -> dict:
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
    }
    base.update(overrides)
    return base


def _make_m4_payload(**overrides) -> dict:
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
        }
        actual = {p.name for p in schema_dir.glob("*.json")}
        self.assertTrue(expected.issubset(actual), msg=f"Missing schemas: {expected - actual}")
        for name in expected:
            data = json.loads((schema_dir / name).read_text(encoding="utf-8"))
            self.assertEqual(data["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_valid_bundles_pass_offline_verification(self) -> None:
        for builder in (
            _make_m1_payload,
            _make_m4_payload,
            _make_salesforce_payload,
            _make_onprem_payload,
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

    def test_release_train_blocks_when_any_gate_missing_and_passes_when_all_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)

            # Empty ledger must fail closed with all 4 missing gates
            empty_eval = ev.evaluate_release_train(root, release_tag="v0.1.0-rc.1")
            self.assertFalse(empty_eval["eligible_for_release"])
            self.assertEqual(
                set(empty_eval["missing_gates"]),
                {"M1", "M4", "salesforce_crm_bridge", "onprem_production_profile"},
            )

            # Populate 3 of 4 gates — still blocked
            (ledger / "m1.json").write_text(
                json.dumps(_sign_bundle(_make_m1_payload(), signer_identity="auditor@acme.org")),
                encoding="utf-8",
            )
            (ledger / "m4.json").write_text(
                json.dumps(_sign_bundle(_make_m4_payload(), signer_identity="cfo@acme.org")),
                encoding="utf-8",
            )
            (ledger / "sf.json").write_text(
                json.dumps(
                    _sign_bundle(_make_salesforce_payload(), signer_identity="ci@arkhe.org")
                ),
                encoding="utf-8",
            )
            partial_eval = ev.evaluate_release_train(root, release_tag="v0.1.0-rc.1")
            self.assertFalse(partial_eval["eligible_for_release"])
            self.assertEqual(partial_eval["missing_gates"], ["onprem_production_profile"])

            # Populate 4th gate (6 on-prem rehearsals) — passes!
            (ledger / "onprem.json").write_text(
                json.dumps(_sign_bundle(_make_onprem_payload(), signer_identity="ops@acme.org")),
                encoding="utf-8",
            )
            full_eval = ev.evaluate_release_train(root, release_tag="v0.1.0-rc.1")
            self.assertTrue(full_eval["eligible_for_release"], msg=full_eval)
            self.assertEqual(full_eval["missing_gates"], [])
            self.assertEqual(full_eval["invalid_bundle_count"], 0)


if __name__ == "__main__":
    unittest.main()
