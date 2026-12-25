"""Fachada Python fina para co-atestação TEE multi-esquema apoiada por `arkhe-native` (`arkhe-tee`).

Delega a derivação determinística canônica V2 de `report_data` (`ARKHE-TEE-COATTEST-V2`,
SHA-256 com `workload_id` obrigatório, mantendo suporte explícito ao legado V1 BLAKE3),
a validação/digest de `TrustedBaseManifest`, o digest BLAKE3 de provas e a avaliação
fail-closed de `ProofSchemePolicy` ao kernel nativo Rust em `arkhe_native._native`.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

from .contract import _require_native

CO_ATTESTATION_DOMAIN_V1 = b"ARKHE-TEE-COATTEST-V1"
CO_ATTESTATION_DOMAIN_V2 = b"ARKHE-TEE-COATTEST-V2"
CO_ATTESTATION_DOMAIN = CO_ATTESTATION_DOMAIN_V2
CO_ATTESTATION_MANIFEST_DOMAIN = b"ARKHE-TEE-COATTEST-MANIFEST-V2"
PQ_STARK_DOMAIN = b"ARKHE-PQ-STARK-HASH-V1"

APPROVED = "APPROVED"
REJECTED_DEPRECATED_PROOF_SCHEME = "REJECTED_DEPRECATED_PROOF_SCHEME"
REJECTED_MISSING_TEE_ATTESTATION = "REJECTED_MISSING_TEE_ATTESTATION"
REJECTED_INVALID_TEE_ATTESTATION = "REJECTED_INVALID_TEE_ATTESTATION"
REJECTED_UNSUPPORTED_PROOF_SCHEME = "REJECTED_UNSUPPORTED_PROOF_SCHEME"
REJECTED_INVALID_PROOF = "REJECTED_INVALID_PROOF"
REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST = "REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST"
ZERO_ACTION_DIGEST = "ZERO_ACTION_DIGEST"
ZERO_WORKLOAD_ID = "ZERO_WORKLOAD_ID"
_ZERO_DIGEST_32 = b"\x00" * 32


class ProofSchemeId(str, Enum):
    """Identificadores canônicos de esquemas de prova ZK/PQ."""

    BN254_GROTH16 = "PROOF_SCHEME_BN254_GROTH16"
    BLS12_381_GROTH16 = "PROOF_SCHEME_BLS12_381_GROTH16"
    PQ_STARK_HASH = "PROOF_SCHEME_PQ_STARK_HASH"


class ProofSchemeStatus(str, Enum):
    """Estado de ciclo de vida de um esquema de prova."""

    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class ProofSchemePolicy:
    """Política de governança de um esquema de prova (espelho de ModelRegistry.ProofSchemePolicy)."""

    scheme_id: ProofSchemeId
    status: ProofSchemeStatus
    sunset_timestamp: int
    requires_tee_co_attestation: bool = True

    def __post_init__(self) -> None:
        if self.sunset_timestamp < 0:
            raise ValueError("sunset_timestamp deve ser um inteiro não negativo")
        native = _require_native()
        native.validate_proof_scheme_policy(
            self.scheme_id.value,
            self.status.value,
            self.sunset_timestamp,
            self.requires_tee_co_attestation,
        )

    def evaluate(self, now_secs: int) -> tuple[bool, str]:
        if now_secs < 0:
            raise ValueError("now_secs deve ser um inteiro não negativo")
        native = _require_native()
        ok, reason = native.evaluate_proof_scheme_policy(
            self.scheme_id.value,
            self.status.value,
            self.sunset_timestamp,
            self.requires_tee_co_attestation,
            now_secs,
        )
        return bool(ok), str(reason)


@dataclass(frozen=True)
class SchemeProofEnvelope:
    """Envelope de prova marcado por esquema emitido pelo prover off-chain."""

    proof_scheme_id: ProofSchemeId
    image_id_hex: str
    proof_bytes: bytes
    public_inputs_hex: tuple[str, ...]

    def proof_digest(self) -> bytes:
        native = _require_native()
        return bytes(native.blake3_bytes(self.proof_bytes))


@dataclass(frozen=True)
class WavsSgxTeeAttestation:
    """Atestação TEE WAVS/SGX vinculada por domínio ao envelope de prova."""

    enclave_measurement_hex: str
    report_data: bytes
    issued_at_secs: int
    attestor_id: str
    signature_hex: str


@dataclass(frozen=True)
class TrustedBaseManifest:
    """Manifesto explícito da base confiável (Trusted Base) delegado ao kernel nativo."""

    source_hash: str
    binary_hash: str
    compiler_version: str
    axioms_manifest_hash: str
    enclave_measurement_hex: str

    def is_complete(self) -> bool:
        native = _require_native()
        return bool(
            native.validate_trusted_base_manifest(
                self.source_hash,
                self.binary_hash,
                self.compiler_version,
                self.axioms_manifest_hash,
                self.enclave_measurement_hex,
            )
        )

    def digest(self) -> bytes:
        native = _require_native()
        return bytes(
            native.trusted_base_manifest_digest(
                self.source_hash,
                self.binary_hash,
                self.compiler_version,
                self.axioms_manifest_hash,
                self.enclave_measurement_hex,
            )
        )


@dataclass(frozen=True)
class CoAttestedProofBundle:
    """Pacote duplo (prova ZK/PQ + co-atestação TEE WAVS/SGX) para submissão on-chain."""

    model_id: str
    action_digest: bytes
    workload_id: bytes
    trusted_base_manifest: TrustedBaseManifest
    envelope: SchemeProofEnvelope
    tee_attestation: WavsSgxTeeAttestation | None


def derive_co_attestation_report_data(
    scheme_id: ProofSchemeId | str,
    action_digest: bytes,
    proof_digest: bytes,
) -> bytes:
    """Deriva `report_data` de 64 bytes delegando para `arkhe_tee::co_attestation` via `arkhe-native`."""
    scheme_str = scheme_id.value if isinstance(scheme_id, ProofSchemeId) else str(scheme_id)
    native = _require_native()
    return bytes(native.derive_co_attestation_report_data(scheme_str, action_digest, proof_digest))


def derive_co_attestation_report_data_v1(
    scheme_id: ProofSchemeId | str,
    action_digest: bytes,
    proof_digest: bytes,
) -> bytes:
    """Deriva `report_data` legado V1 (BLAKE3) de 64 bytes via `arkhe-native`."""
    scheme_str = scheme_id.value if isinstance(scheme_id, ProofSchemeId) else str(scheme_id)
    native = _require_native()
    return bytes(
        native.derive_co_attestation_report_data_v1(scheme_str, action_digest, proof_digest)
    )


def derive_co_attestation_report_data_with_workload(
    scheme_id: ProofSchemeId | str,
    action_digest: bytes,
    proof_digest: bytes,
    workload_id: bytes,
) -> bytes:
    """Deriva `report_data` canônico V2 (SHA-256) com `workload_id` de 32 bytes via `arkhe-native`."""
    scheme_str = scheme_id.value if isinstance(scheme_id, ProofSchemeId) else str(scheme_id)
    native = _require_native()
    return bytes(
        native.derive_co_attestation_report_data_with_workload(
            scheme_str, action_digest, proof_digest, workload_id
        )
    )


def derive_co_attestation_report_data_with_manifest(
    scheme_id: ProofSchemeId | str,
    action_digest: bytes,
    proof_digest: bytes,
    workload_id: bytes,
    manifest_digest: bytes,
) -> bytes:
    """Deriva `report_data` V2 (SHA-256) com `workload_id` e `TrustedBaseManifest` via `arkhe-native`."""
    scheme_str = scheme_id.value if isinstance(scheme_id, ProofSchemeId) else str(scheme_id)
    native = _require_native()
    return bytes(
        native.derive_co_attestation_report_data_with_manifest(
            scheme_str, action_digest, proof_digest, workload_id, manifest_digest
        )
    )


def verify_co_attestation_binding(
    scheme_id: ProofSchemeId | str,
    image_id_hex: str,
    proof_bytes: bytes,
    action_digest: bytes,
    workload_id: bytes,
    report_data: bytes,
    trusted_base_manifest: TrustedBaseManifest,
    issued_at_secs: int,
    public_inputs_hex: Sequence[str] | None = None,
    *,
    manifest_bound_report_data: bool = True,
) -> bool:
    """Delega a verificação fail-closed do vínculo de co-atestação diretamente ao `arkhe-tee` via `arkhe-native`."""
    if issued_at_secs < 0:
        raise ValueError("issued_at_secs deve ser um inteiro não negativo")
    scheme_str = scheme_id.value if isinstance(scheme_id, ProofSchemeId) else str(scheme_id)
    native = _require_native()
    return bool(
        native.verify_co_attestation_binding(
            scheme_str,
            image_id_hex,
            proof_bytes,
            action_digest,
            workload_id,
            report_data,
            trusted_base_manifest.source_hash,
            trusted_base_manifest.binary_hash,
            trusted_base_manifest.compiler_version,
            trusted_base_manifest.axioms_manifest_hash,
            trusted_base_manifest.enclave_measurement_hex,
            issued_at_secs,
            list(public_inputs_hex) if public_inputs_hex is not None else None,
            manifest_bound_report_data,
        )
    )


def derive_co_attestation_report_data_with_domain(
    domain: bytes,
    scheme_id: ProofSchemeId | str,
    action_digest: bytes,
    proof_digest: bytes,
) -> bytes:
    """Deriva `report_data` de 64 bytes com domínio explícito via `arkhe-native`."""
    scheme_str = scheme_id.value if isinstance(scheme_id, ProofSchemeId) else str(scheme_id)
    native = _require_native()
    return bytes(
        native.derive_co_attestation_report_data_with_domain(
            domain, scheme_str, action_digest, proof_digest
        )
    )


def _sign_tee_attestation(
    attestor_secret: bytes,
    measurement_hex: str,
    report_data: bytes,
    issued_at_secs: int,
    workload_id: bytes,
    trusted_base_manifest_digest: bytes,
) -> str:
    msg = (
        CO_ATTESTATION_DOMAIN
        + measurement_hex.lower().encode("utf-8")
        + report_data
        + issued_at_secs.to_bytes(8, "big")
        + workload_id
        + trusted_base_manifest_digest
    )
    return hmac.new(attestor_secret, msg, hashlib.sha256).hexdigest()


class MultiSchemeProverRelayer:
    """Emissor e verificador off-chain para migração escalonada BN254 -> BLS12-381 -> PQ STARK."""

    def __init__(
        self,
        policies: Mapping[ProofSchemeId, ProofSchemePolicy],
        pinned_measurements: Sequence[str],
        attestor_secrets: Mapping[str, bytes],
        max_tee_age_secs: int = 3600,
    ) -> None:
        self._policies: dict[ProofSchemeId, ProofSchemePolicy] = dict(policies)
        self._pinned_measurements = {m.lower() for m in pinned_measurements}
        self._attestor_secrets = dict(attestor_secrets)
        self._max_tee_age_secs = max_tee_age_secs
        self._model_bindings: dict[str, ProofSchemeId] = {}

    def register_policy(self, policy: ProofSchemePolicy) -> None:
        self._policies[policy.scheme_id] = policy

    def deprecate_scheme(self, scheme_id: ProofSchemeId) -> None:
        existing = self._policies.get(scheme_id)
        if existing is None:
            raise KeyError(f"esquema não registrado: {scheme_id}")
        self._policies[scheme_id] = ProofSchemePolicy(
            scheme_id=existing.scheme_id,
            status=ProofSchemeStatus.DEPRECATED,
            sunset_timestamp=existing.sunset_timestamp,
            requires_tee_co_attestation=existing.requires_tee_co_attestation,
        )

    def revoke_scheme(self, scheme_id: ProofSchemeId) -> None:
        existing = self._policies.get(scheme_id)
        if existing is None:
            raise KeyError(f"esquema não registrado: {scheme_id}")
        self._policies[scheme_id] = ProofSchemePolicy(
            scheme_id=existing.scheme_id,
            status=ProofSchemeStatus.REVOKED,
            sunset_timestamp=existing.sunset_timestamp,
            requires_tee_co_attestation=existing.requires_tee_co_attestation,
        )

    def bind_model(self, model_id: str, scheme_id: ProofSchemeId, now_secs: int) -> None:
        policy = self._policies.get(scheme_id)
        if policy is None:
            raise ValueError(REJECTED_UNSUPPORTED_PROOF_SCHEME)
        ok, reason = policy.evaluate(now_secs)
        if not ok:
            raise ValueError(reason)
        self._model_bindings[model_id] = scheme_id

    def emit_bundle(
        self,
        *,
        model_id: str,
        scheme_id: ProofSchemeId,
        image_id_hex: str,
        action_digest: bytes,
        proof_bytes: bytes,
        public_inputs_hex: Sequence[str],
        enclave_measurement_hex: str,
        attestor_id: str,
        issued_at_secs: int,
        workload_id: bytes,
        trusted_base_manifest: TrustedBaseManifest,
    ) -> CoAttestedProofBundle:
        """Emite pacote co-atestado (prova ZK/PQ + atestação TEE WAVS/SGX).

        Contrato fail-closed alinhado a `arkhe-tee/src/co_attestation.rs`:
        rejeita com `ValueError` caso `action_digest` (`ZERO_ACTION_DIGEST`) ou
        `workload_id` (`ZERO_WORKLOAD_ID`) sejam compostos por 32 bytes zerados
        ou não possuam exatamente 32 bytes.
        """
        if len(action_digest) != 32:
            raise ValueError("action_digest deve conter exatamente 32 bytes")
        if action_digest == _ZERO_DIGEST_32:
            raise ValueError(ZERO_ACTION_DIGEST)
        if len(workload_id) != 32:
            raise ValueError("workload_id deve conter exatamente 32 bytes")
        if workload_id == _ZERO_DIGEST_32:
            raise ValueError(ZERO_WORKLOAD_ID)
        if not trusted_base_manifest.is_complete():
            raise ValueError(REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST)
        if trusted_base_manifest.enclave_measurement_hex.lower() != enclave_measurement_hex.lower():
            raise ValueError(REJECTED_INVALID_TEE_ATTESTATION)

        envelope = SchemeProofEnvelope(
            proof_scheme_id=scheme_id,
            image_id_hex=image_id_hex,
            proof_bytes=proof_bytes,
            public_inputs_hex=tuple(public_inputs_hex),
        )
        report_data = derive_co_attestation_report_data_with_workload(
            scheme_id, action_digest, envelope.proof_digest(), workload_id
        )
        if not verify_co_attestation_binding(
            scheme_id,
            image_id_hex,
            proof_bytes,
            action_digest,
            workload_id,
            report_data,
            trusted_base_manifest,
            issued_at_secs,
            public_inputs_hex,
            manifest_bound_report_data=False,
        ):
            raise ValueError(REJECTED_INVALID_TEE_ATTESTATION)
        secret = self._attestor_secrets[attestor_id]
        sig = _sign_tee_attestation(
            secret,
            enclave_measurement_hex,
            report_data,
            issued_at_secs,
            workload_id,
            trusted_base_manifest.digest(),
        )
        tee = WavsSgxTeeAttestation(
            enclave_measurement_hex=enclave_measurement_hex.lower(),
            report_data=report_data,
            issued_at_secs=issued_at_secs,
            attestor_id=attestor_id,
            signature_hex=sig,
        )
        return CoAttestedProofBundle(
            model_id=model_id,
            action_digest=action_digest,
            workload_id=workload_id,
            trusted_base_manifest=trusted_base_manifest,
            envelope=envelope,
            tee_attestation=tee,
        )

    def verify_bundle(self, bundle: CoAttestedProofBundle, now_secs: int) -> tuple[bool, str]:
        """Verifica pacote co-atestado de forma fail-closed.

        Retorna `(False, ZERO_ACTION_DIGEST)` se `bundle.action_digest == b"\\x00" * 32`
        e `(False, ZERO_WORKLOAD_ID)` se `bundle.workload_id == b"\\x00" * 32`,
        espelhando a regra fail-closed de `arkhe-tee/src/co_attestation.rs`.
        """
        scheme_id = bundle.envelope.proof_scheme_id
        bound = self._model_bindings.get(bundle.model_id)
        if bound is not None and bound != scheme_id:
            return False, REJECTED_UNSUPPORTED_PROOF_SCHEME

        policy = self._policies.get(scheme_id)
        if policy is None:
            return False, REJECTED_UNSUPPORTED_PROOF_SCHEME

        active, reason = policy.evaluate(now_secs)
        if not active:
            return False, reason

        if not bundle.envelope.proof_bytes or not bundle.envelope.image_id_hex:
            return False, REJECTED_INVALID_PROOF
        if all(c in "0x" for c in bundle.envelope.image_id_hex.lower()):
            return False, REJECTED_INVALID_PROOF

        if len(bundle.action_digest) != 32 or len(bundle.workload_id) != 32:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if bundle.action_digest == _ZERO_DIGEST_32:
            return False, ZERO_ACTION_DIGEST
        if bundle.workload_id == _ZERO_DIGEST_32:
            return False, ZERO_WORKLOAD_ID
        if not bundle.trusted_base_manifest.is_complete():
            return False, REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST

        if bundle.tee_attestation is None:
            return False, REJECTED_MISSING_TEE_ATTESTATION

        tee = bundle.tee_attestation
        if tee.enclave_measurement_hex.lower() not in self._pinned_measurements:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if (
            bundle.trusted_base_manifest.enclave_measurement_hex.lower()
            != tee.enclave_measurement_hex.lower()
        ):
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if tee.issued_at_secs <= 0 or tee.issued_at_secs > now_secs:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if now_secs - tee.issued_at_secs > self._max_tee_age_secs:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        try:
            binding_ok = verify_co_attestation_binding(
                scheme_id,
                bundle.envelope.image_id_hex,
                bundle.envelope.proof_bytes,
                bundle.action_digest,
                bundle.workload_id,
                tee.report_data,
                bundle.trusted_base_manifest,
                tee.issued_at_secs,
                bundle.envelope.public_inputs_hex,
                manifest_bound_report_data=False,
            )
        except ValueError:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if not binding_ok:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        secret = self._attestor_secrets.get(tee.attestor_id)
        if secret is None:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        expected_sig = _sign_tee_attestation(
            secret,
            tee.enclave_measurement_hex,
            tee.report_data,
            tee.issued_at_secs,
            bundle.workload_id,
            bundle.trusted_base_manifest.digest(),
        )
        if not hmac.compare_digest(tee.signature_hex, expected_sig):
            return False, REJECTED_INVALID_TEE_ATTESTATION

        return True, APPROVED


__all__ = [
    "APPROVED",
    "CO_ATTESTATION_DOMAIN",
    "CO_ATTESTATION_DOMAIN_V1",
    "CO_ATTESTATION_DOMAIN_V2",
    "CO_ATTESTATION_MANIFEST_DOMAIN",
    "CoAttestedProofBundle",
    "MultiSchemeProverRelayer",
    "PQ_STARK_DOMAIN",
    "ProofSchemeId",
    "ProofSchemePolicy",
    "ProofSchemeStatus",
    "REJECTED_DEPRECATED_PROOF_SCHEME",
    "REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST",
    "REJECTED_INVALID_PROOF",
    "REJECTED_INVALID_TEE_ATTESTATION",
    "REJECTED_MISSING_TEE_ATTESTATION",
    "REJECTED_UNSUPPORTED_PROOF_SCHEME",
    "SchemeProofEnvelope",
    "TrustedBaseManifest",
    "WavsSgxTeeAttestation",
    "ZERO_ACTION_DIGEST",
    "ZERO_WORKLOAD_ID",
    "derive_co_attestation_report_data",
    "derive_co_attestation_report_data_v1",
    "derive_co_attestation_report_data_with_domain",
    "derive_co_attestation_report_data_with_manifest",
    "derive_co_attestation_report_data_with_workload",
    "verify_co_attestation_binding",
]
