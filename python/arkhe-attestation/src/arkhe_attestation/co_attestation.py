"""Pipeline off-chain de envelopes multi-esquema (BN254, BLS12-381, PQ STARK) e co-atestação TEE WAVS/SGX.

Compatível bit a bit com `arkhe-tee::co_attestation` (`BLAKE3("ARKHE-TEE-COATTEST-V1" || scheme || action || proof)`)
e com os contratos `ProofSchemeRouter`, `ModelRegistry`, `ActionGate` e `ArkheValidityBridge` em `arkhe-chain`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

CO_ATTESTATION_DOMAIN = b"ARKHE-TEE-COATTEST-V1"
PQ_STARK_DOMAIN = b"ARKHE-PQ-STARK-HASH-V1"

APPROVED = "APPROVED"
REJECTED_DEPRECATED_PROOF_SCHEME = "REJECTED_DEPRECATED_PROOF_SCHEME"
REJECTED_MISSING_TEE_ATTESTATION = "REJECTED_MISSING_TEE_ATTESTATION"
REJECTED_INVALID_TEE_ATTESTATION = "REJECTED_INVALID_TEE_ATTESTATION"
REJECTED_UNSUPPORTED_PROOF_SCHEME = "REJECTED_UNSUPPORTED_PROOF_SCHEME"
REJECTED_INVALID_PROOF = "REJECTED_INVALID_PROOF"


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

    def evaluate(self, now_secs: int) -> tuple[bool, str]:
        raise NotImplementedError("ProofSchemePolicy.evaluate ainda não implementado")


@dataclass(frozen=True)
class SchemeProofEnvelope:
    """Envelope de prova marcado por esquema emitido pelo prover off-chain."""

    proof_scheme_id: ProofSchemeId
    image_id_hex: str
    proof_bytes: bytes
    public_inputs_hex: tuple[str, ...]

    def proof_digest(self) -> bytes:
        raise NotImplementedError("SchemeProofEnvelope.proof_digest ainda não implementado")


@dataclass(frozen=True)
class WavsSgxTeeAttestation:
    """Atestação TEE WAVS/SGX vinculada por domínio ao envelope de prova."""

    enclave_measurement_hex: str
    report_data: bytes
    issued_at_secs: int
    attestor_id: str
    signature_hex: str


@dataclass(frozen=True)
class CoAttestedProofBundle:
    """Pacote duplo (prova ZK/PQ + co-atestação TEE WAVS/SGX) para submissão on-chain."""

    model_id: str
    action_digest: bytes
    envelope: SchemeProofEnvelope
    tee_attestation: WavsSgxTeeAttestation | None


def derive_co_attestation_report_data(
    scheme_id: ProofSchemeId,
    action_digest: bytes,
    proof_digest: bytes,
) -> bytes:
    """Deriva `report_data` de 64 bytes idêntico a `arkhe_tee::derive_co_attestation_report_data`."""
    raise NotImplementedError("derive_co_attestation_report_data ainda não implementado")


class MultiSchemeProverRelayer:
    """Emissor e verificador off-chain para migração escalonada BN254 -> BLS12-381 -> PQ STARK."""

    def __init__(
        self,
        policies: Mapping[ProofSchemeId, ProofSchemePolicy],
        pinned_measurements: Sequence[str],
        attestor_secrets: Mapping[str, bytes],
        max_tee_age_secs: int = 3600,
    ) -> None:
        raise NotImplementedError("MultiSchemeProverRelayer ainda não implementado")

    def register_policy(self, policy: ProofSchemePolicy) -> None:
        raise NotImplementedError("MultiSchemeProverRelayer.register_policy ainda não implementado")

    def deprecate_scheme(self, scheme_id: ProofSchemeId) -> None:
        raise NotImplementedError("MultiSchemeProverRelayer.deprecate_scheme ainda não implementado")

    def revoke_scheme(self, scheme_id: ProofSchemeId) -> None:
        raise NotImplementedError("MultiSchemeProverRelayer.revoke_scheme ainda não implementado")

    def bind_model(self, model_id: str, scheme_id: ProofSchemeId, now_secs: int) -> None:
        raise NotImplementedError("MultiSchemeProverRelayer.bind_model ainda não implementado")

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
    ) -> CoAttestedProofBundle:
        raise NotImplementedError("MultiSchemeProverRelayer.emit_bundle ainda não implementado")

    def verify_bundle(self, bundle: CoAttestedProofBundle, now_secs: int) -> tuple[bool, str]:
        raise NotImplementedError("MultiSchemeProverRelayer.verify_bundle ainda não implementado")
