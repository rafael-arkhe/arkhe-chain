"""Helper canônico para construção de SignedLedgerEnvelope em testes de release."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import export_ledger_bundle as elb  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

DEFAULT_COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
DEFAULT_ARTIFACT_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
DEFAULT_REPORT_SHA256 = "b7a1f3e0d94c2c1284a6e77f9417d9a1c55d08e2c11b0c9f44d2a1b6e3f09876"
DEFAULT_WORKLOAD_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01"
DEFAULT_TRUSTED_BASE_MANIFEST_SHA256 = (
    "102030405060708090a0b0c0d0e0f00123456789abcdef0123456789abcdef01"
)
DEFAULT_ED25519_SEED = bytes(range(11, 43))
DEFAULT_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_CERTIFICATE_IDENTITY = (
    "https://github.com/independent-lab/replication/.github/workflows/replicate.yml@refs/heads/main"
)


def _ed25519_point_compress(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, -1, ev._ED25519_P)
    x_aff = (x * z_inv) % ev._ED25519_P
    y_aff = (y * z_inv) % ev._ED25519_P
    return (y_aff | ((x_aff & 1) << 255)).to_bytes(32, "little")


def ed25519_sign_digest(seed: bytes, payload_sha256: str) -> tuple[str, str]:
    """Assina um digest SHA-256 em hex usando Ed25519 determinístico para testes."""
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


def build_signed_ledger_envelope(
    payload: dict[str, Any],
    *,
    signer_identity: str = "auditor@independent-lab.org",
    scheme: str = "cosign-oidc-bundle-v0.3",
    cosign_bundle_path: str | None = "bundle.json.sigstore.json",
    signed_at_utc: str = "2026-12-19T12:00:00Z",
    oidc_issuer: str = DEFAULT_OIDC_ISSUER,
    certificate_identity: str = DEFAULT_CERTIFICATE_IDENTITY,
    git_commit: str | None = None,
    workload_id: str = DEFAULT_WORKLOAD_ID,
    trusted_base_manifest_sha256: str = DEFAULT_TRUSTED_BASE_MANIFEST_SHA256,
    ed25519_seed: bytes = DEFAULT_ED25519_SEED,
    public_key_id: str = "independent-lab-ed25519-01",
) -> dict[str, Any]:
    """Anexa uma assinatura canônica com proveniência obrigatória ao payload de evidência."""
    bundle = dict(payload)
    digest = ev.compute_canonical_payload_sha256(bundle)
    resolved_commit = (
        git_commit
        if git_commit is not None
        else bundle.get("commit_sha")
        or bundle.get("target_commit_sha")
        or bundle.get("git_commit")
        or DEFAULT_COMMIT_SHA
    )

    if scheme == "cosign-oidc-bundle-v0.3":
        envelope = elb.SignedLedgerEnvelope(
            signer_identity=signer_identity,
            oidc_issuer=oidc_issuer,
            certificate_identity=certificate_identity,
            git_commit=resolved_commit,
            workload_id=workload_id,
            trusted_base_manifest_sha256=trusted_base_manifest_sha256,
            cosign_bundle_path=cosign_bundle_path,
            signed_at_utc=signed_at_utc,
        )
        sig = envelope.to_signature_dict(digest)
    else:
        provenance = ev.SignedEnvelopeProvenance(
            git_commit=resolved_commit,
            workload_id=workload_id,
            trusted_base_manifest_sha256=trusted_base_manifest_sha256,
        )
        _, signature_hex = ed25519_sign_digest(ed25519_seed, digest)
        sig = {
            "schema": ev.SIGNATURE_SCHEMA,
            "signature_scheme": scheme,
            "payload_sha256": digest,
            "signer_identity": signer_identity,
            "signed_at_utc": signed_at_utc,
            "public_key_id": public_key_id,
            "signature_hex": signature_hex,
            **provenance.to_envelope_fields(),
        }

    bundle["signature"] = sig
    return bundle


def build_independent_replication_bundle(
    *,
    scheme: str = "cosign-oidc-bundle-v0.3",
    signer_identity: str = "lead-replicator@independent-lab.org",
    cosign_bundle_path: str | None = "replication.json.sigstore.json",
    signed_at_utc: str = "2026-12-19T12:00:00Z",
    git_commit: str = DEFAULT_COMMIT_SHA,
    workload_id: str = DEFAULT_WORKLOAD_ID,
    trusted_base_manifest_sha256: str = DEFAULT_TRUSTED_BASE_MANIFEST_SHA256,
    ed25519_seed: bytes = DEFAULT_ED25519_SEED,
    public_key_id: str = "independent-lab-ed25519-01",
    **overrides: Any,
) -> dict[str, Any]:
    """Constrói um independent_replication_bundle assinado com o envelope canônico."""
    payload: dict[str, Any] = {
        "replicator_org": "Independent Empirical Verification Lab",
        "coi_declaration_status": ev.REPLICATION_COI_NO_CONFLICT,
        "no_coi_attestation": True,
        "replicated_artifact_sha256": DEFAULT_ARTIFACT_SHA256,
        "reproduction_report_sha256": DEFAULT_REPORT_SHA256,
    }
    payload.update(overrides)
    if "signature" in overrides:
        return payload
    return build_signed_ledger_envelope(
        payload,
        signer_identity=signer_identity,
        scheme=scheme,
        cosign_bundle_path=cosign_bundle_path,
        signed_at_utc=signed_at_utc,
        git_commit=git_commit,
        workload_id=workload_id,
        trusted_base_manifest_sha256=trusted_base_manifest_sha256,
        ed25519_seed=ed25519_seed,
        public_key_id=public_key_id,
    )


def write_cosign_dsse(
    directory: Path,
    cosign_name: str,
    subject_name: str,
    digest: str,
) -> Path:
    """Grava um bundle Cosign DSSE v0.3 mínimo para testes offline do ledger."""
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
    target = directory / cosign_name
    target.write_text(json.dumps(cosign), encoding="utf-8")
    return target
