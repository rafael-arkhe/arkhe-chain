"""Contrato fechado e verificador autônomo de reprodução externa (O-05).

Módulo standalone desenhado para fechar a lacuna ``O-05`` da Checklist AGI Verificável
(48 itens): permite que um terceiro independente reproduza e valide artefatos
publicados usando apenas o bundle JSON publicado, a chave pública do produtor e
(opcionalmente) o diretório de artefatos, **sem importar código de modelo ou runtime**
(como ``arkhe_runtime``, ``cognition``, ``torch``, ``jax`` ou pacotes internos).

Invariantes normativos (*fail-closed*):
- Esquema fechado (``additionalProperties: false``) em todos os objetos do bundle e do
  relatório;
- Desserialização JSON estrita (rejeita ``NaN``, ``Infinity``, ``-Infinity``, chaves
  duplicadas, colisões NFC e UTF-8 inválido);
- Canonicalização determinística RFC 8785 (JCS) + SHA-256 sobre o payload;
- Autenticidade criptográfica Ed25519 com separação de domínio explícita;
- Separação estrita produtor/verificador ``V-02`` (``verifier_id != producer_id``);
- Reprodução determinística de checksums de artefatos e digests de veredictos;
- Zero nós ``assert`` em código de produção (ativo integralmente sob ``python3 -O``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

O05_BUNDLE_SCHEMA_VERSION = "usf.o05-external-reproduction-bundle.v1"
O05_REPORT_SCHEMA_VERSION = "usf.o05-external-reproduction-report.v1"
O05_SIGNATURE_ALGORITHM_ED25519 = "Ed25519"
O05_SIGNATURE_DOMAIN_SEP = b"ARKHE-O05-EXTERNAL-REPRODUCTION-V1\x00"

FORBIDDEN_RUNTIME_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "cognition",
    "arkhe_native",
    "arkhe_attestation",
    "arkhe_validators",
    "torch",
    "jax",
)

ALLOWED_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "payload",
        "payload_jcs_digest",
        "signature_algorithm",
        "signature_b64",
        "producer_public_key_id",
    }
)

ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "bundle_id",
        "producer_id",
        "created_at_utc",
        "artifacts",
        "verdicts",
    }
)

ALLOWED_ARTIFACT_KEYS: frozenset[str] = frozenset(
    {
        "artifact_id",
        "relative_path",
        "sha256",
        "size_bytes",
    }
)

ALLOWED_VERDICT_KEYS: frozenset[str] = frozenset(
    {
        "claim_id",
        "outcome",
        "artifact_ids",
        "verdict_jcs_digest",
    }
)

ALLOWED_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "status",
        "failure_code",
        "reason",
        "bundle_id",
        "producer_id",
        "verifier_id",
        "payload_jcs_digest",
        "verified_artifacts_count",
        "verified_verdicts_count",
        "disk_artifacts_checked",
        "reproduced_verdicts",
        "report_jcs_digest",
    }
)


class VerificationStatus(str, Enum):
    """Status normativo do relatório de reprodução independente externa (O-05)."""

    VERIFIED = "VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"


class VerdictOutcome(str, Enum):
    """Resultado determinístico fechado de um veredicto publicado no bundle."""

    PASS = "PASS"
    FAIL = "FAIL"
    HOLD = "HOLD"


class O05FailureCode(str, Enum):
    """Códigos determinísticos de falha fechada do verificador O-05."""

    STRICT_JSON_ERROR = "O05_STRICT_JSON_ERROR"
    CLOSED_SCHEMA_VIOLATION = "O05_CLOSED_SCHEMA_VIOLATION"
    NON_FINITE_NUMBER = "O05_NON_FINITE_NUMBER"
    V02_SEPARATION_VIOLATION = "O05_V02_SEPARATION_VIOLATION"
    PUBLIC_KEY_INVALID = "O05_PUBLIC_KEY_INVALID"
    SIGNATURE_INVALID = "O05_SIGNATURE_INVALID"
    PAYLOAD_DIGEST_MISMATCH = "O05_PAYLOAD_DIGEST_MISMATCH"
    ARTIFACT_INTEGRITY_FAILURE = "O05_ARTIFACT_INTEGRITY_FAILURE"
    ARTIFACT_PATH_UNSAFE = "O05_ARTIFACT_PATH_UNSAFE"
    VERDICT_REPRODUCTION_MISMATCH = "O05_VERDICT_REPRODUCTION_MISMATCH"
    CRYPTO_BACKEND_UNAVAILABLE = "O05_CRYPTO_BACKEND_UNAVAILABLE"
    INPUT_IO_ERROR = "O05_INPUT_IO_ERROR"


class ExternalReproductionError(Exception):
    """Erro estruturado *fail-closed* emitido pelo verificador O-05."""

    def __init__(
        self,
        failure_code: O05FailureCode,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.failure_code = failure_code
        self.message = message
        self.details: dict[str, Any] = dict(details) if details is not None else {}


@dataclass(frozen=True)
class PublishedArtifactRecord:
    """Registro fechado e imutável de um artefato publicado no bundle O-05."""

    artifact_id: str
    relative_path: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class DeterministicVerdictRecord:
    """Registro fechado e imutável de um veredicto determinístico reproduzível."""

    claim_id: str
    outcome: VerdictOutcome
    artifact_ids: tuple[str, ...]
    verdict_jcs_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "outcome": self.outcome.value,
            "artifact_ids": list(self.artifact_ids),
            "verdict_jcs_digest": self.verdict_jcs_digest,
        }


@dataclass(frozen=True)
class ReproductionPayload:
    """Payload canônico assinado pelo produtor no bundle de reprodução O-05."""

    bundle_id: str
    producer_id: str
    created_at_utc: str
    artifacts: tuple[PublishedArtifactRecord, ...]
    verdicts: tuple[DeterministicVerdictRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "producer_id": self.producer_id,
            "created_at_utc": self.created_at_utc,
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "verdicts": [verdict.to_dict() for verdict in self.verdicts],
        }


@dataclass(frozen=True)
class PublishedReproductionBundle:
    """Envelope fechado de artefatos publicados e assinatura Ed25519 (O-05)."""

    schema_version: str
    payload: ReproductionPayload
    payload_jcs_digest: str
    signature_algorithm: str
    signature_b64: str
    producer_public_key_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "payload": self.payload.to_dict(),
            "payload_jcs_digest": self.payload_jcs_digest,
            "signature_algorithm": self.signature_algorithm,
            "signature_b64": self.signature_b64,
            "producer_public_key_id": self.producer_public_key_id,
        }


@dataclass(frozen=True)
class ExternalReproductionReport:
    """Relatório fechado e imutável emitido pelo verificador independente O-05."""

    schema_version: str
    status: VerificationStatus
    failure_code: str | None
    reason: str
    bundle_id: str | None
    producer_id: str | None
    verifier_id: str
    payload_jcs_digest: str | None
    verified_artifacts_count: int
    verified_verdicts_count: int
    disk_artifacts_checked: bool
    reproduced_verdicts: tuple[dict[str, Any], ...]
    report_jcs_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status.value,
            "failure_code": self.failure_code,
            "reason": self.reason,
            "bundle_id": self.bundle_id,
            "producer_id": self.producer_id,
            "verifier_id": self.verifier_id,
            "payload_jcs_digest": self.payload_jcs_digest,
            "verified_artifacts_count": self.verified_artifacts_count,
            "verified_verdicts_count": self.verified_verdicts_count,
            "disk_artifacts_checked": self.disk_artifacts_checked,
            "reproduced_verdicts": [dict(v) for v in self.reproduced_verdicts],
            "report_jcs_digest": self.report_jcs_digest,
        }


def strict_json_loads(raw: str) -> Any:
    """Desserializa JSON em modo estrito (sem NaN/Infinity, duplicatas ou UTF-8 inválido)."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def serialize_rfc8785_jcs(obj: Any) -> bytes:
    """Serializa uma estrutura JSON validada para bytes UTF-8 canônicos RFC 8785 (JCS)."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def canonical_jcs_digest(obj: Any) -> str:
    """Calcula ``sha256:<hex>`` sobre a representação canônica RFC 8785 (JCS)."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def compute_verdict_digest(
    claim_id: str,
    outcome: VerdictOutcome | str,
    artifact_checksums: Mapping[str, str],
) -> str:
    """Calcula o digest determinístico JCS+SHA-256 de um veredicto a partir dos artefatos."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def build_signed_reproduction_bundle(
    *,
    bundle_id: str,
    producer_id: str,
    created_at_utc: str,
    artifacts: Sequence[PublishedArtifactRecord],
    verdicts: Sequence[tuple[str, VerdictOutcome | str, Sequence[str]]],
    private_key_bytes: bytes,
    producer_public_key_id: str,
) -> dict[str, Any]:
    """Constrói e assina (Ed25519) um bundle fechado O-05 pronto para publicação externa."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def verify_reproduction_bundle(
    raw_bundle: str | Mapping[str, Any],
    *,
    public_key: str | bytes,
    verifier_id: str,
    artifacts_dir: Path | str | None = None,
    raise_on_failure: bool = False,
) -> ExternalReproductionReport:
    """Verifica um bundle publicado O-05 em modo estritamente *fail-closed*."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def verify_reproduction_bundle_file(
    bundle_path: Path | str,
    *,
    public_key_path_or_value: Path | str,
    verifier_id: str,
    artifacts_dir: Path | str | None = None,
) -> ExternalReproductionReport:
    """Carrega e verifica um arquivo de bundle O-05 e chave pública em modo *fail-closed*."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI standalone do verificador O-05."""
    raise NotImplementedError("Contrato O-05 ainda não implementado (Commit 1 fail-first).")


if __name__ == "__main__":
    raise SystemExit(main())
