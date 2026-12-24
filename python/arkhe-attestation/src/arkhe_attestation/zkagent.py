"""Contrato canônico do formato `.zkagent` vinculado a AFiR e AKG-MMR-v2.

Define o schema `ZkAgentEnvelope`, o resultado estruturado `ZkAgentVerificationResult`,
o protocolo `SnarkProofBackend` e a interface abstrata fail-closed `ZkAgentVerifier`,
reutilizando diretamente os esquemas de prova (`ProofSchemeId`) e a camada MMR existente
em `arkhe_attestation`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from .co_attestation import REJECTED_UNSUPPORTED_PROOF_SCHEME, ProofSchemeId

ZKAGENT_ENVELOPE_SCHEMA = "arkhe-zkagent/v1"
ZKAGENT_BINDING_DOMAIN = b"ARKHE-ZKAGENT-BINDING-V1\n"
ZKAGENT_PACKAGE_EXTENSION = ".zkagent"

SUPPORTED_ZKAGENT_PROOF_SCHEMES: frozenset[str] = frozenset(
    {
        ProofSchemeId.BN254_GROTH16.value,
        ProofSchemeId.BLS12_381_GROTH16.value,
        ProofSchemeId.PQ_STARK_HASH.value,
    }
)

ZKAGENT_APPROVED = "APPROVED"
REJECTED_INVALID_ENVELOPE = "REJECTED_INVALID_ENVELOPE"
REJECTED_EMPTY_PROOF = "REJECTED_EMPTY_PROOF"
REJECTED_MISSING_VERIFYING_KEY = "REJECTED_MISSING_VERIFYING_KEY"
REJECTED_UNKNOWN_VERIFYING_KEY = "REJECTED_UNKNOWN_VERIFYING_KEY"
REJECTED_INVALID_AFIR_RECEIPT_ID = "REJECTED_INVALID_AFIR_RECEIPT_ID"
REJECTED_INVALID_MMR_ROOT = "REJECTED_INVALID_MMR_ROOT"
REJECTED_MISSING_MMR_ANCHOR = "REJECTED_MISSING_MMR_ANCHOR"
REJECTED_AFIR_MMR_BINDING_MISMATCH = "REJECTED_AFIR_MMR_BINDING_MISMATCH"
REJECTED_MISSING_SNARK_BACKEND = "REJECTED_MISSING_SNARK_BACKEND"
REJECTED_INVALID_SNARK_PROOF = "REJECTED_INVALID_SNARK_PROOF"
REJECTED_SECRET_LEAKAGE = "REJECTED_SECRET_LEAKAGE"

_ENVELOPE_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "schema",
        "execution_metadata",
        "input_sha256",
        "output_sha256",
        "proof_scheme",
        "verifying_key_id",
        "proof_bytes_hex",
        "afir_receipt_id",
        "mmr_root",
        "binding_digest",
    }
)


@dataclass(frozen=True)
class ZkAgentEnvelope:
    """Envelope canônico `.zkagent` que vincula execução de agente a SNARK + AFiR/MMR."""

    execution_metadata: dict[str, Any]
    input_sha256: str
    output_sha256: str
    proof_scheme: str
    verifying_key_id: str
    proof_bytes: bytes
    afir_receipt_id: str
    mmr_root: str
    binding_digest: str
    schema: str = ZKAGENT_ENVELOPE_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        """Serializa o envelope em dicionário JSON canônico."""
        return {
            "schema": self.schema,
            "execution_metadata": dict(self.execution_metadata),
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "proof_scheme": self.proof_scheme,
            "verifying_key_id": self.verifying_key_id,
            "proof_bytes_hex": self.proof_bytes.hex(),
            "afir_receipt_id": self.afir_receipt_id,
            "mmr_root": self.mmr_root,
            "binding_digest": self.binding_digest,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ZkAgentEnvelope:
        """Desserializa um dicionário JSON em `ZkAgentEnvelope` com validação estrutural estrita."""
        if not isinstance(data, Mapping):
            raise ValueError("FAIL_CLOSED: envelope .zkagent deve ser um objeto JSON")

        keys = set(data.keys())
        missing = sorted(_ENVELOPE_REQUIRED_FIELDS - keys)
        if missing:
            raise ValueError(
                f"FAIL_CLOSED: campos obrigatórios ausentes em ZkAgentEnvelope: {', '.join(missing)}"
            )
        extra = sorted(keys - _ENVELOPE_REQUIRED_FIELDS)
        if extra:
            raise ValueError(
                f"FAIL_CLOSED: campos desconhecidos em ZkAgentEnvelope: {', '.join(extra)}"
            )

        schema = data["schema"]
        if not isinstance(schema, str) or schema != ZKAGENT_ENVELOPE_SCHEMA:
            raise ValueError(f"FAIL_CLOSED: schema .zkagent não suportado: {schema!r}")

        metadata = data["execution_metadata"]
        if not isinstance(metadata, Mapping):
            raise ValueError("FAIL_CLOSED: execution_metadata deve ser um objeto JSON")

        proof_hex = data["proof_bytes_hex"]
        if not isinstance(proof_hex, str) or not proof_hex.strip():
            raise ValueError("FAIL_CLOSED: proof_bytes_hex deve ser hexadecimal não vazio")
        try:
            proof_bytes = bytes.fromhex(proof_hex)
        except ValueError as exc:
            raise ValueError(f"FAIL_CLOSED: proof_bytes_hex inválido: {exc}") from exc

        for field_name in (
            "input_sha256",
            "output_sha256",
            "proof_scheme",
            "verifying_key_id",
            "afir_receipt_id",
            "mmr_root",
            "binding_digest",
        ):
            if not isinstance(data[field_name], str):
                raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string")

        return cls(
            schema=schema,
            execution_metadata=dict(metadata),
            input_sha256=data["input_sha256"],
            output_sha256=data["output_sha256"],
            proof_scheme=data["proof_scheme"],
            verifying_key_id=data["verifying_key_id"],
            proof_bytes=proof_bytes,
            afir_receipt_id=data["afir_receipt_id"],
            mmr_root=data["mmr_root"],
            binding_digest=data["binding_digest"],
        )


@dataclass(frozen=True)
class ZkAgentVerificationResult:
    """Resultado estruturado da verificação fail-closed de um envelope `.zkagent`."""

    allowed: bool
    reason: str
    checks: dict[str, bool] = field(default_factory=dict)
    envelope_binding_digest: str = ""


@runtime_checkable
class SnarkProofBackend(Protocol):
    """Protocolo de backend criptográfico para verificação de provas SNARK."""

    def verify_snark(
        self,
        *,
        proof_scheme: str,
        verifying_key_id: str,
        verifying_key: bytes,
        public_inputs_digest: bytes,
        proof_bytes: bytes,
    ) -> bool:
        """Verifica a prova SNARK contra a chave de verificação e o digest público vinculado."""
        ...


class ZkAgentVerifier(ABC):
    """Interface abstrata de verificador fail-closed para envelopes `.zkagent`."""

    @abstractmethod
    def verify(
        self,
        envelope: ZkAgentEnvelope,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Valida estrutura, vínculo AFiR/MMR e prova SNARK em modo fail-closed."""


__all__ = [
    "REJECTED_AFIR_MMR_BINDING_MISMATCH",
    "REJECTED_EMPTY_PROOF",
    "REJECTED_INVALID_AFIR_RECEIPT_ID",
    "REJECTED_INVALID_ENVELOPE",
    "REJECTED_INVALID_MMR_ROOT",
    "REJECTED_INVALID_SNARK_PROOF",
    "REJECTED_MISSING_MMR_ANCHOR",
    "REJECTED_MISSING_SNARK_BACKEND",
    "REJECTED_MISSING_VERIFYING_KEY",
    "REJECTED_SECRET_LEAKAGE",
    "REJECTED_UNKNOWN_VERIFYING_KEY",
    "REJECTED_UNSUPPORTED_PROOF_SCHEME",
    "SUPPORTED_ZKAGENT_PROOF_SCHEMES",
    "ZKAGENT_APPROVED",
    "ZKAGENT_BINDING_DOMAIN",
    "ZKAGENT_ENVELOPE_SCHEMA",
    "ZKAGENT_PACKAGE_EXTENSION",
    "SnarkProofBackend",
    "ZkAgentEnvelope",
    "ZkAgentVerificationResult",
    "ZkAgentVerifier",
]
