"""Testes consumidores do portão de replicação independente sem COI na qualificação de release."""

from __future__ import annotations

import base64
import hashlib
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
ARTIFACT_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
REPORT_SHA256 = "b7a1f3e0d94c2c1284a6e77f9417d9a1c55d08e2c11b0c9f44d2a1b6e3f09876"
ATTESTATION_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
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


def _sign_envelope(
    payload: dict[str, Any],
    *,
    signer_identity: str = "auditor@independent-lab.org",
    scheme: str = "cosign-oidc-bundle-v0.3",
    cosign_bundle_path: str = "bundle.json.sigstore.json",
    ed25519_seed: bytes = TEST_ED25519_SEED,
    public_key_id: str = "independent-lab-ed25519-01",
    git_commit: str | None = None,
    workload_id: str = ARTIFACT_SHA256,
    trusted_base_manifest_sha256: str = ATTESTATION_DIGEST,
) -> dict[str, Any]:
    bundle = dict(payload)
    digest = ev.compute_canonical_payload_sha256(bundle)
    resolved_git_commit = git_commit or str(bundle.get("commit_sha") or COMMIT_SHA)
    sig: dict[str, Any] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": scheme,
        "payload_sha256": digest,
        "signer_identity": signer_identity,
        "signed_at_utc": "2026-12-19T12:00:00Z",
        "git_commit": resolved_git_commit,
        "workload_id": workload_id,
        "trusted_base_manifest_sha256": trusted_base_manifest_sha256,
    }
    if scheme == "cosign-oidc-bundle-v0.3":
        sig["oidc_issuer"] = "https://token.actions.githubusercontent.com"
        sig["certificate_identity"] = (
            "https://github.com/independent-lab/replication/.github/workflows/replicate.yml@refs/heads/main"
        )
        sig["cosign_bundle_path"] = cosign_bundle_path
    else:
        sig["public_key_id"] = public_key_id
        _, sig["signature_hex"] = _ed25519_sign_digest(ed25519_seed, digest)
    bundle["signature"] = sig
    return bundle


def _make_replication_bundle(
    *,
    scheme: str = "cosign-oidc-bundle-v0.3",
    signer_identity: str = "lead-replicator@independent-lab.org",
    cosign_bundle_path: str = "replication.json.sigstore.json",
    **overrides: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "replicator_org": "Independent Empirical Verification Lab",
        "coi_declaration_status": ev.REPLICATION_COI_NO_CONFLICT,
        "no_coi_attestation": True,
        "replicated_artifact_sha256": ARTIFACT_SHA256,
        "reproduction_report_sha256": REPORT_SHA256,
    }
    payload.update(overrides)
    if "signature" in overrides:
        return payload
    return _sign_envelope(
        payload,
        signer_identity=signer_identity,
        scheme=scheme,
        cosign_bundle_path=cosign_bundle_path,
    )


def _make_acal_payload(*, include_replication: bool = True, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": ev.SCHEMA_ACAL,
        "authority": False,
        "gate": "acal_epistemic_qualification",
        "release_tag": "v0.2.0-rc.1",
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
        "ablation_report_sha256": ARTIFACT_SHA256,
        "executed_at_utc": "2026-12-19T11:55:00Z",
    }
    if include_replication:
        base[ev.REPLICATION_BUNDLE_FIELD] = _make_replication_bundle()
    base.update(overrides)
    return base


def _make_cognitive_m1_payload(
    *, include_replication: bool = True, **overrides: Any
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": ev.SCHEMA_M1,
        "authority": False,
        "gate": "M1",
        "release_tag": "arkhe-verify-v0.2.0",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "45625806852",
        "auditor": "Acme Security Labs (@ext-auditor)",
        "executed_at_utc": "2026-12-19T10:00:00Z",
        "os_arch": "Ubuntu 24.04 x86_64",
        "archive": "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip",
        "archive_sha256": ARTIFACT_SHA256,
        "report_path": "docs/evidence/2026-12-19-acme/GATE0-REPORT-acme.md",
        "report_sha256": REPORT_SHA256,
        "verdicts_checked": 9,
        "verdicts_passed": 9,
        "sigstore_verified": True,
        "independence_confirmed": True,
        "clean_environment_confirmed": True,
        "no_private_secrets_confirmed": True,
        "packages_cognitive_modules": True,
        "epistemic_label": "CONFIRMADO",
        "acal_epistemic_attestation": {
            "tau_floor": 0.85,
            "ablation_verdict": "PASS",
            "ablation_seed": 42,
            "ablation_report_sha256": ARTIFACT_SHA256,
            "epistemic_label": "CONFIRMADO",
            "attestation_digest": ATTESTATION_DIGEST,
        },
        "prereg_manifest_ref": {
            "manifest_path": "docs/preregistration/m1-gate0-prereg.v1.json",
            "manifest_sha256": ARTIFACT_SHA256,
            "signed_at_utc": "2026-12-19T09:00:00Z",
            "signature_scheme": "cosign-oidc-bundle-v0.3",
        },
        "trusted_base_manifest": {
            "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
            "gate_id": ev.GATE_ID_M1,
            "source_hash": ARTIFACT_SHA256,
            "binary_hash": ATTESTATION_DIGEST,
            "proof_hash": REPORT_SHA256,
            "compiler_version": "rustc 1.100.1",
            "trusted_keys": [
                {
                    "key_id": "replication-lab-key-01",
                    "algorithm": "ed25519",
                    "public_key_sha256": ARTIFACT_SHA256,
                }
            ],
            "tau_classification": "CONFIRMADO",
        },
    }
    if include_replication:
        base[ev.REPLICATION_BUNDLE_FIELD] = _make_replication_bundle()
    base.update(overrides)
    return base


def _write_cosign_dsse(directory: Path, cosign_name: str, subject_name: str, digest: str) -> None:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subject_name, "digest": {"sha256": digest}}],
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


def test_release_gate_requires_independent_replication_attestation() -> None:
    """Portão de release deve bloquear fail-closed sem replicação independente ou com COI declarado."""
    # 1. Ausência de independent_replication_bundle bloqueia com EVIDENCE_REPLICATION_BUNDLE_MISSING
    missing_bundle = _sign_envelope(_make_acal_payload(include_replication=False))
    res_missing = ev.verify_evidence_bundle(missing_bundle)
    assert not res_missing["ok"], "Bundle ACAL sem independent_replication_bundle deveria falhar"
    assert ev.EVIDENCE_REPLICATION_BUNDLE_MISSING in res_missing["error_codes"], res_missing

    # 2. COI declarado (coi_declaration_status != "NO_CONFLICT") bloqueia com EVIDENCE_REPLICATION_COI_CONFLICT
    coi_conflict_bundle = _sign_envelope(
        _make_acal_payload(
            independent_replication_bundle=_make_replication_bundle(
                coi_declaration_status="CONFLICT_DECLARED"
            )
        )
    )
    res_coi = ev.verify_evidence_bundle(coi_conflict_bundle)
    assert not res_coi["ok"], "Bundle com COI declarado deveria falhar"
    assert ev.EVIDENCE_REPLICATION_COI_CONFLICT in res_coi["error_codes"], res_coi

    # 3. no_coi_attestation=False bloqueia com EVIDENCE_REPLICATION_COI_CONFLICT
    no_coi_false_bundle = _sign_envelope(
        _make_acal_payload(
            independent_replication_bundle=_make_replication_bundle(no_coi_attestation=False)
        )
    )
    res_no_coi_false = ev.verify_evidence_bundle(no_coi_false_bundle)
    assert not res_no_coi_false["ok"], "Bundle com no_coi_attestation=False deveria falhar"
    assert ev.EVIDENCE_REPLICATION_COI_CONFLICT in res_no_coi_false["error_codes"], res_no_coi_false

    # 4. Auto-replicação pelo autor (rafael-arkhe) bloqueia por COI e independência
    self_repl_bundle = _sign_envelope(
        _make_acal_payload(
            independent_replication_bundle=_make_replication_bundle(replicator_org="rafael-arkhe")
        )
    )
    res_self = ev.verify_evidence_bundle(self_repl_bundle)
    assert not res_self["ok"], "Auto-replicação por rafael-arkhe deveria falhar"
    assert ev.EVIDENCE_REPLICATION_COI_CONFLICT in res_self["error_codes"], res_self
    assert "EVIDENCE_INDEPENDENCE_VIOLATION" in res_self["error_codes"], res_self

    # 5. Hashes SHA-256 truncados ou zerados bloqueiam com EVIDENCE_REPLICATION_HASH_INVALID
    bad_hash_bundle = _sign_envelope(
        _make_acal_payload(
            independent_replication_bundle=_make_replication_bundle(
                replicated_artifact_sha256="deadbeef",
                reproduction_report_sha256=ev.ZERO_SHA256,
            )
        )
    )
    res_hash = ev.verify_evidence_bundle(bad_hash_bundle)
    assert not res_hash["ok"], "Hashes SHA-256 inválidos/zerados deveriam falhar"
    assert ev.EVIDENCE_REPLICATION_HASH_INVALID in res_hash["error_codes"], res_hash
    assert ev.EVIDENCE_ZERO_SHA256_FORBIDDEN in res_hash["error_codes"], res_hash

    # 6. Bundle válido com replicação independente sem COI e hashes SHA-256 completos passa
    valid_bundle = _sign_envelope(_make_acal_payload(include_replication=True))
    res_valid = ev.verify_evidence_bundle(valid_bundle)
    assert res_valid["ok"], f"Bundle válido deveria passar: {res_valid['errors']}"
    assert res_valid["error_codes"] == []

    # 7. Contrato ReleaseReplicationRequirement retorna dataclass imutável quando válido
    errors: list[dict[str, Any]] = []
    req = ev.validate_independent_replication_bundle(valid_bundle, errors)
    assert errors == [], errors
    assert isinstance(req, ev.ReleaseReplicationRequirement)
    assert req.replicator_org == "Independent Empirical Verification Lab"
    assert req.coi_declaration_status == "NO_CONFLICT"
    assert req.replicated_artifact_sha256 == ARTIFACT_SHA256
    assert req.reproduction_report_sha256 == REPORT_SHA256
    assert req.no_coi_attestation is True


class ReleaseReplicationGateTests(unittest.TestCase):
    def test_release_gate_requires_independent_replication_attestation(self) -> None:
        test_release_gate_requires_independent_replication_attestation()

    def test_cognitive_m1_requires_independent_replication_and_closes_when_valid(self) -> None:
        missing = _sign_envelope(_make_cognitive_m1_payload(include_replication=False))
        res_missing = ev.verify_evidence_bundle(missing)
        self.assertFalse(res_missing["ok"])
        self.assertIn(ev.EVIDENCE_REPLICATION_BUNDLE_MISSING, res_missing["error_codes"])

        valid = _sign_envelope(_make_cognitive_m1_payload(include_replication=True))
        res_valid = ev.verify_evidence_bundle(valid)
        self.assertTrue(res_valid["ok"], msg=res_valid["errors"])

    def test_ed25519_independent_replication_signature_verified_cryptographically(self) -> None:
        repl = _make_replication_bundle(scheme="ed25519-detached-v1")
        repl_digest = repl["signature"]["payload_sha256"]
        pubkey_hex, _ = _ed25519_sign_digest(TEST_ED25519_SEED, repl_digest)
        trusted = {"independent-lab-ed25519-01": pubkey_hex}

        bundle = _sign_envelope(
            _make_acal_payload(independent_replication_bundle=repl),
            scheme="ed25519-detached-v1",
        )
        res_ok = ev.verify_evidence_bundle(bundle, trusted_pubkeys=trusted)
        self.assertTrue(res_ok["ok"], msg=res_ok["errors"])

        # Sem chave confiável ou com assinatura adulterada deve falhar fail-closed
        res_untrusted = ev.verify_evidence_bundle(bundle)
        self.assertFalse(res_untrusted["ok"])
        self.assertIn(ev.EVIDENCE_REPLICATION_SIGNATURE_INVALID, res_untrusted["error_codes"])

        tampered = json.loads(json.dumps(bundle))
        tampered[ev.REPLICATION_BUNDLE_FIELD]["signature"]["signature_hex"] = "ab" * 64
        res_tampered = ev.verify_evidence_bundle(tampered, trusted_pubkeys=trusted)
        self.assertFalse(res_tampered["ok"])
        self.assertIn(ev.EVIDENCE_REPLICATION_SIGNATURE_INVALID, res_tampered["error_codes"])

    def test_evaluate_release_train_blocks_on_missing_or_coi_replication_in_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)

            # M1 cognitivo sem replicação independente bloqueia technical_preview
            m1_no_repl = _sign_envelope(
                _make_cognitive_m1_payload(include_replication=False),
                cosign_bundle_path="m1.json.sigstore.json",
            )
            _write_cosign_dsse(
                ledger,
                "m1.json.sigstore.json",
                "m1.json",
                m1_no_repl["signature"]["payload_sha256"],
            )
            (ledger / "m1.json").write_text(json.dumps(m1_no_repl), encoding="utf-8")

            blocked = ev.evaluate_release_train(
                root, release_tag="v0.2.0-rc.1", tier=ev.TIER_TECHNICAL_PREVIEW
            )
            self.assertFalse(blocked["eligible_for_release"])
            self.assertIn(ev.EVIDENCE_REPLICATION_BUNDLE_MISSING, blocked["error_codes"])

            # M1 cognitivo com replicação independente sem COI válida desbloqueia technical_preview
            repl = _make_replication_bundle(cosign_bundle_path="m1.repl.sigstore.json")
            _write_cosign_dsse(
                ledger,
                "m1.repl.sigstore.json",
                "m1.repl.json",
                repl["signature"]["payload_sha256"],
            )
            m1_valid = _sign_envelope(
                _make_cognitive_m1_payload(independent_replication_bundle=repl),
                cosign_bundle_path="m1.json.sigstore.json",
            )
            _write_cosign_dsse(
                ledger, "m1.json.sigstore.json", "m1.json", m1_valid["signature"]["payload_sha256"]
            )
            (ledger / "m1.json").write_text(json.dumps(m1_valid), encoding="utf-8")

            passed = ev.evaluate_release_train(
                root, release_tag="v0.2.0-rc.1", tier=ev.TIER_TECHNICAL_PREVIEW
            )
            self.assertTrue(passed["eligible_for_release"], msg=passed)
            self.assertEqual(passed["error_codes"], [])


if __name__ == "__main__":
    unittest.main()
