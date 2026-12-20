"""Testes consumidores exigindo `prereg_manifest_ref` assinado nos bundles M1/M4."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"


def _make_prereg_ref(**overrides: Any) -> dict[str, Any]:
    ref: dict[str, Any] = {
        "manifest_path": "docs/preregistration/m1-m4-release-prereg.v1.json",
        "manifest_sha256": VALID_SHA256,
        "signed_at_utc": "2026-12-12T09:00:00Z",
        "signature_scheme": "cosign-oidc-bundle-v0.3",
    }
    ref.update(overrides)
    return ref


def _sign_bundle(payload: dict[str, Any], *, signer_identity: str) -> dict[str, Any]:
    bundle = dict(payload)
    digest = ev.compute_canonical_payload_sha256(bundle)
    bundle["signature"] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": "cosign-oidc-bundle-v0.3",
        "payload_sha256": digest,
        "signer_identity": signer_identity,
        "signed_at_utc": "2026-12-12T12:00:00Z",
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": (
            "https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main"
        ),
        "git_commit": payload.get("commit_sha", COMMIT_SHA),
        "workload_id": VALID_SHA256,
        "trusted_base_manifest_sha256": VALID_SHA256,
        "cosign_bundle_path": "bundle.json.sigstore.json",
    }
    return bundle


def _write_signed_bundle(directory: Path, filename: str, bundle: dict[str, Any]) -> Path:
    cosign_name = f"{filename}.sigstore.json"
    sig = bundle["signature"]
    sig["cosign_bundle_path"] = cosign_name
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": filename, "digest": {"sha256": sig["payload_sha256"]}}],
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
    path = directory / filename
    path.write_text(json.dumps(bundle), encoding="utf-8")
    return path


def _make_m1_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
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
        "prereg_manifest_ref": _make_prereg_ref(signed_at_utc="2026-12-12T09:00:00Z"),
        "trusted_base_manifest": {
            "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
            "gate_id": ev.GATE_ID_M1,
            "source_hash": VALID_SHA256,
            "binary_hash": VALID_SHA256,
            "proof_hash": VALID_SHA256,
            "compiler_version": "rustc 1.100.1",
            "trusted_keys": [
                {
                    "key_id": "acme-audit-key-01",
                    "algorithm": "cosign-oidc-ecdsa-p256",
                    "public_key_sha256": VALID_SHA256,
                }
            ],
            "tau_classification": "DERIVADO",
        },
    }
    payload.update(overrides)
    return payload


def _make_m4_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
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
        "prereg_manifest_ref": _make_prereg_ref(signed_at_utc="2026-12-12T10:00:00Z"),
        "trusted_base_manifest": {
            "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
            "gate_id": ev.GATE_ID_M4,
            "source_hash": VALID_SHA256,
            "binary_hash": VALID_SHA256,
            "proof_hash": VALID_SHA256,
            "compiler_version": "rustc 1.100.1",
            "trusted_keys": [
                {
                    "key_id": "acme-billing-key-01",
                    "algorithm": "cosign-oidc-ecdsa-p256",
                    "public_key_sha256": VALID_SHA256,
                }
            ],
            "tau_classification": "DERIVADO",
        },
    }
    payload.update(overrides)
    return payload


def test_m1_m4_release_gate_rejects_unpreregistered_evidence() -> None:
    """Rejeita bundles M1/M4 sem prereg_manifest_ref ou assinados após a execução."""
    for gate_name, builder, signer, exec_ts in (
        ("M1", _make_m1_payload, "auditor@acme.org", "2026-12-12T10:00:00Z"),
        ("M4", _make_m4_payload, "cfo@acme.org", "2026-12-12T11:00:00Z"),
    ):
        # 1. Ausência de prereg_manifest_ref deve falhar com EVIDENCE_PREREG_MANIFEST_MISSING
        missing_payload = builder()
        del missing_payload["prereg_manifest_ref"]
        res_missing = ev.verify_evidence_bundle(
            _sign_bundle(missing_payload, signer_identity=signer)
        )
        assert not res_missing["ok"], f"{gate_name} sem prereg_manifest_ref deveria falhar"
        assert ev.EVIDENCE_PREREG_MANIFEST_MISSING in res_missing["error_codes"], (
            f"{gate_name}: esperado {ev.EVIDENCE_PREREG_MANIFEST_MISSING}, "
            f"obtido {res_missing['error_codes']}"
        )

        # 2. Manifesto assinado após a execução deve falhar com EVIDENCE_PREREG_TIMESTAMP_ORDER
        post_hoc_payload = builder(
            prereg_manifest_ref=_make_prereg_ref(signed_at_utc="2026-12-12T12:00:00Z")
        )
        res_order = ev.verify_evidence_bundle(
            _sign_bundle(post_hoc_payload, signer_identity=signer)
        )
        assert not res_order["ok"], f"{gate_name} assinado após execução deveria falhar"
        assert ev.EVIDENCE_PREREG_TIMESTAMP_ORDER in res_order["error_codes"], (
            f"{gate_name}: esperado {ev.EVIDENCE_PREREG_TIMESTAMP_ORDER}, "
            f"obtido {res_order['error_codes']}"
        )

        # 3. Igualdade exata (signed_at_utc == executed_at_utc/settled_at_utc) deve ser aceita
        boundary_payload = builder(prereg_manifest_ref=_make_prereg_ref(signed_at_utc=exec_ts))
        res_boundary = ev.verify_evidence_bundle(
            _sign_bundle(boundary_payload, signer_identity=signer)
        )
        assert res_boundary["ok"], f"{gate_name} no limite <= falhou: {res_boundary['errors']}"

        # 4. Manifesto assinado antes da execução deve ser aceito
        valid_res = ev.verify_evidence_bundle(_sign_bundle(builder(), signer_identity=signer))
        assert valid_res["ok"], f"{gate_name} válido falhou: {valid_res['errors']}"

    # 5. evaluate_release_train deve bloquear M1 sem prereg_manifest_ref e destravar quando válido
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ledger = root / "evidence" / "release-ledger"
        ledger.mkdir(parents=True)

        m1_missing = _make_m1_payload()
        del m1_missing["prereg_manifest_ref"]
        _write_signed_bundle(
            ledger,
            "m1.json",
            _sign_bundle(m1_missing, signer_identity="auditor@acme.org"),
        )
        blocked = ev.evaluate_release_train(
            root, release_tag="v0.2.0-alpha.1", tier=ev.TIER_TECHNICAL_PREVIEW
        )
        assert not blocked["eligible_for_release"]
        assert "M1" in blocked["missing_gates"]
        assert ev.EVIDENCE_PREREG_MANIFEST_MISSING in blocked["error_codes"]

        _write_signed_bundle(
            ledger,
            "m1.json",
            _sign_bundle(_make_m1_payload(), signer_identity="auditor@acme.org"),
        )
        passed = ev.evaluate_release_train(
            root, release_tag="v0.2.0-alpha.1", tier=ev.TIER_TECHNICAL_PREVIEW
        )
        assert passed["eligible_for_release"], f"release_train deveria passar: {passed}"
        assert passed["missing_gates"] == []


class ReleasePreregGateTests(unittest.TestCase):
    def test_m1_m4_release_gate_rejects_unpreregistered_evidence(self) -> None:
        test_m1_m4_release_gate_rejects_unpreregistered_evidence()

    def test_rejects_invalid_sha256_zero_digest_and_missing_signature(self) -> None:
        for gate_name, builder, signer in (
            ("M1", _make_m1_payload, "auditor@acme.org"),
            ("M4", _make_m4_payload, "cfo@acme.org"),
        ):
            # SHA-256 zerado deve falhar
            zero_sha = _sign_bundle(
                builder(prereg_manifest_ref=_make_prereg_ref(manifest_sha256="0" * 64)),
                signer_identity=signer,
            )
            res_zero = ev.verify_evidence_bundle(zero_sha)
            self.assertFalse(res_zero["ok"], msg=gate_name)
            self.assertIn(ev.EVIDENCE_ZERO_SHA256_FORBIDDEN, res_zero["error_codes"])
            self.assertIn(ev.EVIDENCE_PREREG_MANIFEST_SHA256_INVALID, res_zero["error_codes"])

            # SHA-256 malformado deve falhar
            bad_sha = _sign_bundle(
                builder(prereg_manifest_ref=_make_prereg_ref(manifest_sha256="not-a-sha256")),
                signer_identity=signer,
            )
            res_bad_sha = ev.verify_evidence_bundle(bad_sha)
            self.assertFalse(res_bad_sha["ok"], msg=gate_name)
            self.assertIn(ev.EVIDENCE_PREREG_MANIFEST_SHA256_INVALID, res_bad_sha["error_codes"])

            # Esquema de assinatura ausente ou "unsigned" deve falhar
            for bad_scheme in ("", "none", "unsigned", None):
                unsigned_ref = _make_prereg_ref(signature_scheme=bad_scheme)
                res_unsigned = ev.verify_evidence_bundle(
                    _sign_bundle(
                        builder(prereg_manifest_ref=unsigned_ref),
                        signer_identity=signer,
                    )
                )
                self.assertFalse(res_unsigned["ok"], msg=f"{gate_name} scheme={bad_scheme!r}")
                self.assertIn(ev.EVIDENCE_PREREG_SIGNATURE_MISSING, res_unsigned["error_codes"])

            # signature_hex zerado deve falhar
            zero_sig = _sign_bundle(
                builder(
                    prereg_manifest_ref=_make_prereg_ref(
                        signature_scheme="ed25519-detached-v1",
                        signature_hex="0" * 128,
                    )
                ),
                signer_identity=signer,
            )
            res_zero_sig = ev.verify_evidence_bundle(zero_sig)
            self.assertFalse(res_zero_sig["ok"], msg=gate_name)
            self.assertIn(ev.EVIDENCE_PREREG_SIGNATURE_MISSING, res_zero_sig["error_codes"])

    def test_m1_m4_json_schemas_require_prereg_manifest_ref(self) -> None:
        schema_dir = ROOT / "schemas" / "release-evidence"
        for schema_name in (
            "m1-third-party-audit.v1.schema.json",
            "m4-commercial-payment.v1.schema.json",
        ):
            schema = json.loads((schema_dir / schema_name).read_text(encoding="utf-8"))
            self.assertIn(ev.PREREG_MANIFEST_REF_KEY, schema["required"], msg=schema_name)
            prop = schema["properties"][ev.PREREG_MANIFEST_REF_KEY]
            self.assertEqual(prop["additionalProperties"], False, msg=schema_name)
            self.assertEqual(
                set(prop["required"]),
                set(ev.PREREG_MANIFEST_REF_REQUIRED_KEYS),
                msg=schema_name,
            )


if __name__ == "__main__":
    unittest.main()
