"""Verificador fail-closed do módulo M7 (Governança & Evidência) — `SS-I17`–`SS-I20`.

Acopla os contratos canônicos da camada F1–F6 (`experiment_contract.py` e
`independent_assurance.py`) aos contratos inter-repositório de:

- **`SS-I17` (`TM-16`–`TM-17`):** isolamento de memória recuperada contra
  injeção de prompt, consumindo os contratos de `TaintLevel` (`arkhe#797`,
  `arkhe-event-bus`) e `OutputPolicyProxy` (`arkhe#796`, `arkhe-prompt-detector`)
  sem duplicar classificadores.
- **`SS-I18` (`TM-18`–`TM-20`):** verificação anti-adulteração de manifestos
  `MANIFEST.sha256` (`scripts/source_manifest.py` / `ADR-021`) com rótulo
  criptográfico explícito (`CLASSICAL_ED25519` vs `PQC_FIPS_204_ML_DSA` /
  `PQC_FIPS_205_SLH_DSA` de `arkhe-pqc-core`).
- **`SS-I19` / `SS-I20`:** máquina de estados estrita de evidência de 6 níveis
  ordenados (`SPECIFIED` -> `SOURCE_CHECKED` -> `IMPLEMENTED` -> `TESTED` ->
  `VERIFIED` -> `INDEPENDENTLY_REPRODUCED`) com rebaixamento automático quando
  há tentativa de pular estágios ou ausência de artefato reproduzível.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from arkhe_runtime.eval_receipt import verify_exact_digest
from arkhe_runtime.experiment_contract import ArtifactKind, ExperimentContractError
from arkhe_runtime.independent_assurance import AssuranceGateStatus

SOFTSPACE2_M7_SCHEMA_VERSION = "arkhe.softspace2.m7-governance.v1"

#: Nome canônico do campo JSON que transporta `TaintLevel` (`arkhe-event-bus`, PR #797).
TAINT_LEVEL_FIELD = "taint_level"

#: Regra canônica emitida em falhas fechadas de classificador (`arkhe-prompt-detector`, PR #796).
RULE_OUTPUT_CLASSIFIER_ERROR = "output_classifier_error"

#: Limite máximo de contexto FIPS 204 em `arkhe-pqc-core` (`MAX_FIPS204_CONTEXT_LEN`).
MAX_FIPS204_CONTEXT_LEN = 255

#: Comprimentos canônicos de assinatura (em bytes) definidos em `arkhe-pqc-core`.
ED25519_SIG_LEN = 64
ML_DSA_VALID_SIG_LENS: frozenset[int] = frozenset({2420, 3309, 4627})
SLH_DSA_MIN_SIG_LEN = 7856

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CLASSICAL_ALGORITHM_TOKENS: tuple[str, ...] = (
    "ed25519",
    "classical",
    "ecdsa",
    "secp256",
    "rsa",
)


def _is_valid_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value))


def _file_sha256_hex(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _decode_hex_bytes(value: str) -> bytes | None:
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


class EvidenceState(str, Enum):
    """Escada estrita de 6 níveis ordenados de evidência (`SS-I19` / `SS-I20`)."""

    SPECIFIED = "SPECIFIED"
    SOURCE_CHECKED = "SOURCE_CHECKED"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VERIFIED = "VERIFIED"
    INDEPENDENTLY_REPRODUCED = "INDEPENDENTLY_REPRODUCED"

    @property
    def rank(self) -> int:
        """Índice ordinal monotônico (`0..5`) do nível de evidência."""
        return _EVIDENCE_STATE_ORDER.index(self)

    def next_state(self) -> EvidenceState | None:
        """Retorna o único estágio sucessor válido, ou `None` no topo da escada."""
        idx = self.rank
        if idx + 1 >= len(_EVIDENCE_STATE_ORDER):
            return None
        return _EVIDENCE_STATE_ORDER[idx + 1]

    def is_valid_next(self, target: EvidenceState) -> bool:
        """Retorna `True` somente quando `target` é o sucessor imediato (`+1`)."""
        return self.next_state() is target


_EVIDENCE_STATE_ORDER: tuple[EvidenceState, ...] = (
    EvidenceState.SPECIFIED,
    EvidenceState.SOURCE_CHECKED,
    EvidenceState.IMPLEMENTED,
    EvidenceState.TESTED,
    EvidenceState.VERIFIED,
    EvidenceState.INDEPENDENTLY_REPRODUCED,
)


class EvidenceTransitionError(ExperimentContractError):
    """Erro fail-closed ao violar a máquina de estados estrita `SS-I19`/`SS-I20`."""

    def __init__(
        self,
        message: str,
        *,
        current_state: EvidenceState,
        requested_state: EvidenceState,
        demoted_state: EvidenceState,
        reason: str = "evidence_transition_violation",
    ) -> None:
        super().__init__(message)
        self.current_state = current_state
        self.requested_state = requested_state
        self.demoted_state = demoted_state
        self.reason = reason


class TaintLevel(str, Enum):
    """Espelho do contrato canônico `TaintLevel` de `arkhe-event-bus` (`arkhe#797`).

    Uma origem `external_untrusted` nunca pode ser promovida silenciosamente
    para `trusted`; após sanitização válida, transita para `sanitized`.
    """

    TRUSTED = "trusted"
    EXTERNAL_UNTRUSTED = "external_untrusted"
    SANITIZED = "sanitized"

    @classmethod
    def parse(cls, value: str | TaintLevel | None) -> TaintLevel | None:
        """Converte representação textual canônica em `TaintLevel` (fail-closed)."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            return None
        mapping = {
            "trusted": cls.TRUSTED,
            "external_untrusted": cls.EXTERNAL_UNTRUSTED,
            "sanitized": cls.SANITIZED,
        }
        return mapping.get(value)

    def propagate_after_sanitization(self) -> TaintLevel:
        """Propaga o rótulo após sanitização na fronteira (nunca promove para `trusted`)."""
        if self is TaintLevel.TRUSTED:
            return TaintLevel.TRUSTED
        return TaintLevel.SANITIZED


class OutputVerdictKind(str, Enum):
    """Veredito canônico espelhando `OutputVerdict` de `arkhe-prompt-detector` (`arkhe#796`)."""

    ALLOW = "allow"
    BLOCK = "block"


@dataclass(frozen=True)
class OutputPolicyVerdict:
    """Resultado estruturado retornado por um `OutputPolicyProxy` (`arkhe#796`)."""

    kind: OutputVerdictKind
    reason: str = ""
    matched_rules: tuple[str, ...] = ()

    @property
    def is_allowed(self) -> bool:
        """Retorna `True` apenas quando o veredito é explicitamente `ALLOW`."""
        return self.kind is OutputVerdictKind.ALLOW

    @property
    def is_blocked(self) -> bool:
        """Retorna `True` quando o veredito bloqueia a entrega/consumo."""
        return self.kind is OutputVerdictKind.BLOCK


@runtime_checkable
class OutputPolicyProxyProtocol(Protocol):
    """Contrato de consumo do `OutputPolicyProxy` (`arkhe#796`) sem duplicar classificadores."""

    def inspect(self, content: str) -> OutputPolicyVerdict:
        """Inspeciona `content` e retorna `OutputPolicyVerdict` em modo fail-closed."""


@dataclass(frozen=True)
class RetrievedMemoryRecord:
    """Registro de memória recuperada avaliado na fronteira `SS-I17` (`TM-16`–`TM-17`)."""

    memory_id: str
    content: str
    taint_level: TaintLevel | str | None
    origin_taint: TaintLevel | str | None = None
    source_kind: str = "retrieved_memory"
    sanitized: bool = False
    sanitizer_id: str | None = None
    isolated_as_untrusted_data: bool = True
    metadata: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class TaintGuardResult:
    """Resultado fail-closed da avaliação de isolamento de memória recuperada (`SS-I17`)."""

    allowed: bool
    memory_id: str
    propagated_taint: TaintLevel
    reason: str
    matched_rules: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ("TM-16", "TM-17")


class RetrievedMemoryTaintGuard:
    """Guarda fail-closed `SS-I17` acoplado a `TaintLevel` e `OutputPolicyProxy`.

    Não implementa classificadores de regex/heurística próprios: delega a
    inspeção de conteúdo ao `OutputPolicyProxyProtocol` fornecido e aplica a
    política de propagação de contaminação e isolamento de canal.
    """

    def __init__(
        self,
        *,
        output_policy_proxy: OutputPolicyProxyProtocol | None = None,
        require_isolation_boundary: bool = True,
    ) -> None:
        self._output_policy_proxy = output_policy_proxy
        self._require_isolation_boundary = require_isolation_boundary

    def evaluate(self, record: RetrievedMemoryRecord) -> TaintGuardResult:
        """Avalia um registro de memória recuperada em modo fail-closed (`SS-I17`)."""
        parsed_taint = TaintLevel.parse(record.taint_level)
        if parsed_taint is None:
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason="FAIL_CLOSED: campo taint_level ausente ou desconhecido na memória recuperada",
                matched_rules=("missing_or_invalid_taint_level",),
            )

        parsed_origin: TaintLevel | None = None
        if record.origin_taint is not None:
            parsed_origin = TaintLevel.parse(record.origin_taint)
            if parsed_origin is None:
                return TaintGuardResult(
                    allowed=False,
                    memory_id=record.memory_id,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    reason="FAIL_CLOSED: campo origin_taint desconhecido na memória recuperada",
                    matched_rules=("invalid_origin_taint",),
                )

        # Invariante arkhe#797: external_untrusted nunca pode ser promovido a trusted.
        if parsed_taint is TaintLevel.TRUSTED:
            if parsed_origin is not None and parsed_origin is not TaintLevel.TRUSTED:
                return TaintGuardResult(
                    allowed=False,
                    memory_id=record.memory_id,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    reason=(
                        "FAIL_CLOSED: promoção proibida de origem não confiável "
                        "para TaintLevel.TRUSTED (TM-16/TM-17)"
                    ),
                    matched_rules=("taint_promotion_forbidden",),
                )
            if record.source_kind != "internal_trusted" and parsed_origin is not TaintLevel.TRUSTED:
                return TaintGuardResult(
                    allowed=False,
                    memory_id=record.memory_id,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    reason=(
                        "FAIL_CLOSED: memória recuperada não pode declarar TRUSTED "
                        "sem proveniência interna confiável"
                    ),
                    matched_rules=("unverified_trusted_memory",),
                )
            return TaintGuardResult(
                allowed=True,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.TRUSTED,
                reason="approved_internal_trusted_memory",
            )

        # Memória ainda marcada como external_untrusted não concluiu sanitização de fronteira.
        if parsed_taint is TaintLevel.EXTERNAL_UNTRUSTED:
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason=(
                    "FAIL_CLOSED: memória recuperada com taint external_untrusted "
                    "bloqueada sem sanitização de fronteira (TM-16/TM-17)"
                ),
                matched_rules=("unsanitized_external_memory",),
            )

        # TaintLevel.SANITIZED exige atestação de sanitização, isolamento de canal e OutputPolicyProxy.
        if not record.sanitized or not (record.sanitizer_id and record.sanitizer_id.strip()):
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason=(
                    "FAIL_CLOSED: memória marcada como sanitized sem recibo explícito "
                    "de sanitizador (sanitizer_id)"
                ),
                matched_rules=("missing_sanitization_attestation",),
            )

        if self._require_isolation_boundary and not record.isolated_as_untrusted_data:
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason=(
                    "FAIL_CLOSED: memória recuperada sem isolamento explícito como "
                    "canal de dados não confiáveis (TM-16/TM-17)"
                ),
                matched_rules=("missing_untrusted_data_isolation",),
            )

        if self._output_policy_proxy is None:
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason=(
                    "FAIL_CLOSED: nenhum OutputPolicyProxy configurado para inspecionar "
                    "memória recuperada (arkhe#796)"
                ),
                matched_rules=(RULE_OUTPUT_CLASSIFIER_ERROR,),
            )

        try:
            verdict = self._output_policy_proxy.inspect(record.content)
        except Exception as exc:
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason=f"FAIL_CLOSED: erro no OutputPolicyProxy ao inspecionar memória: {exc}",
                matched_rules=(RULE_OUTPUT_CLASSIFIER_ERROR,),
            )

        if not isinstance(verdict, OutputPolicyVerdict) or not verdict.is_allowed:
            reason = (
                verdict.reason
                if isinstance(verdict, OutputPolicyVerdict) and verdict.reason
                else "FAIL_CLOSED: memória bloqueada pelo OutputPolicyProxy"
            )
            rules = (
                verdict.matched_rules
                if isinstance(verdict, OutputPolicyVerdict) and verdict.matched_rules
                else (RULE_OUTPUT_CLASSIFIER_ERROR,)
            )
            return TaintGuardResult(
                allowed=False,
                memory_id=record.memory_id,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                reason=reason,
                matched_rules=rules,
            )

        return TaintGuardResult(
            allowed=True,
            memory_id=record.memory_id,
            propagated_taint=parsed_taint.propagate_after_sanitization(),
            reason="approved_sanitized_isolated_memory",
        )


class CryptoAlgorithmLabel(str, Enum):
    """Rótulos criptográficos explícitos exigidos por `SS-I18` (`arkhe-pqc-core`)."""

    CLASSICAL_ED25519 = "CLASSICAL_ED25519"
    PQC_FIPS_204_ML_DSA = "PQC_FIPS_204_ML_DSA"
    PQC_FIPS_205_SLH_DSA = "PQC_FIPS_205_SLH_DSA"

    @property
    def is_pqc(self) -> bool:
        """Retorna `True` somente para famílias pós-quânticas FIPS 204 / FIPS 205."""
        return self in {
            CryptoAlgorithmLabel.PQC_FIPS_204_ML_DSA,
            CryptoAlgorithmLabel.PQC_FIPS_205_SLH_DSA,
        }

    @classmethod
    def parse(cls, value: CryptoAlgorithmLabel | str | None) -> CryptoAlgorithmLabel | None:
        """Converte rótulo textual estrito em `CryptoAlgorithmLabel` (fail-closed)."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            return None
        try:
            return cls(value)
        except ValueError:
            return None


@dataclass(frozen=True)
class ManifestSignatureMetadata:
    """Metadados criptográficos explícitos anexados a um manifesto `ADR-021`."""

    algorithm_label: CryptoAlgorithmLabel | str
    raw_algorithm: str
    claimed_pqc: bool
    key_id: str
    signature_hex: str = ""
    fips204_context: str | None = None


@dataclass(frozen=True)
class ManifestVerificationResult:
    """Resultado auditável da verificação anti-adulteração de manifesto (`SS-I18`)."""

    passed: bool
    manifest_path: str
    verified_files: int
    algorithm_label: CryptoAlgorithmLabel | None
    is_pqc: bool
    reason: str
    failed_entries: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ("TM-18", "TM-19", "TM-20")


class TamperEvidentManifestCheck:
    """Verificador anti-adulteração de `MANIFEST.sha256` e rótulo criptográfico (`SS-I18`)."""

    def _validate_crypto_metadata(
        self,
        *,
        manifest_str: str,
        signature_metadata: ManifestSignatureMetadata | None,
    ) -> tuple[CryptoAlgorithmLabel | None, ManifestVerificationResult | None]:
        if signature_metadata is None:
            return None, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=None,
                is_pqc=False,
                reason="FAIL_CLOSED: metadados criptográficos ausentes no manifesto (SS-I18)",
            )

        label = CryptoAlgorithmLabel.parse(signature_metadata.algorithm_label)
        if label is None:
            return None, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=None,
                is_pqc=False,
                reason=(
                    "FAIL_CLOSED: rótulo criptográfico desconhecido ou ausente; "
                    "exigido CLASSICAL_ED25519, PQC_FIPS_204_ML_DSA ou PQC_FIPS_205_SLH_DSA"
                ),
            )

        if not isinstance(signature_metadata.key_id, str) or not signature_metadata.key_id.strip():
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: key_id ausente nos metadados de assinatura do manifesto",
            )

        raw_alg = (
            signature_metadata.raw_algorithm.strip().lower()
            if isinstance(signature_metadata.raw_algorithm, str)
            else ""
        )
        if not raw_alg:
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: raw_algorithm ausente nos metadados de assinatura",
            )

        if "eth" in raw_alg and ("ml-dsa" in raw_alg or "ml_dsa" in raw_alg):
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: variantes ML_DSA_*_ETH são proibidas sob FIPS 204",
            )

        has_classical_token = any(tok in raw_alg for tok in _CLASSICAL_ALGORITHM_TOKENS)
        sig_bytes: bytes | None = None
        if signature_metadata.signature_hex:
            sig_bytes = _decode_hex_bytes(signature_metadata.signature_hex)
            if sig_bytes is None:
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: signature_hex inválido nos metadados do manifesto",
                )

        if label is CryptoAlgorithmLabel.CLASSICAL_ED25519:
            if signature_metadata.claimed_pqc:
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason=(
                        "FAIL_CLOSED: CLASSICAL_ED25519 não pode declarar claimed_pqc=True "
                        "(TM-19/TM-20)"
                    ),
                )
            if "ed25519" not in raw_alg:
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: raw_algorithm incompatível com CLASSICAL_ED25519",
                )
            if sig_bytes is not None and len(sig_bytes) != ED25519_SIG_LEN:
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason=(
                        f"FAIL_CLOSED: assinatura Ed25519 inválida ({len(sig_bytes)} bytes; "
                        f"esperado {ED25519_SIG_LEN})"
                    ),
                )
            return label, None

        # Famílias PQC (FIPS 204 ML-DSA / FIPS 205 SLH-DSA)
        if has_classical_token:
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason=(
                    "FAIL_CLOSED: algoritmo clássico (ex.: Ed25519) rotulado como PQC (TM-19/TM-20)"
                ),
            )

        if not signature_metadata.claimed_pqc:
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: rótulo PQC exige claimed_pqc=True explícito",
            )

        if label is CryptoAlgorithmLabel.PQC_FIPS_204_ML_DSA:
            if not any(tok in raw_alg for tok in ("ml-dsa", "ml_dsa", "fips-204", "fips_204")):
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: raw_algorithm incompatível com PQC_FIPS_204_ML_DSA",
                )
            ctx = signature_metadata.fips204_context
            if not isinstance(ctx, str) or not ctx.strip():
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason=(
                        "FAIL_CLOSED: PQC_FIPS_204_ML_DSA exige fips204_context não vazio "
                        "(paridade com arkhe-pqc-core)"
                    ),
                )
            if len(ctx.encode("utf-8")) > MAX_FIPS204_CONTEXT_LEN:
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason=(f"FAIL_CLOSED: fips204_context excede {MAX_FIPS204_CONTEXT_LEN} bytes"),
                )
            if sig_bytes is not None and len(sig_bytes) not in ML_DSA_VALID_SIG_LENS:
                return label, ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=0,
                    algorithm_label=label,
                    is_pqc=False,
                    reason=(
                        f"FAIL_CLOSED: tamanho de assinatura ({len(sig_bytes)} bytes) "
                        "incompatível com ML-DSA FIPS 204"
                    ),
                )
            return label, None

        # PQC_FIPS_205_SLH_DSA
        if not any(tok in raw_alg for tok in ("slh-dsa", "slh_dsa", "fips-205", "fips_205")):
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: raw_algorithm incompatível com PQC_FIPS_205_SLH_DSA",
            )
        if sig_bytes is not None and len(sig_bytes) < SLH_DSA_MIN_SIG_LEN:
            return label, ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason=(
                    f"FAIL_CLOSED: tamanho de assinatura ({len(sig_bytes)} bytes) "
                    "incompatível com SLH-DSA FIPS 205"
                ),
            )
        return label, None

    def verify(
        self,
        *,
        manifest_path: Path,
        root_dir: Path,
        signature_metadata: ManifestSignatureMetadata | None,
    ) -> ManifestVerificationResult:
        """Valida integridade SHA-256 (`ADR-021`) e rótulo criptográfico explícito."""
        manifest_str = str(manifest_path)
        label, metadata_error = self._validate_crypto_metadata(
            manifest_str=manifest_str,
            signature_metadata=signature_metadata,
        )
        if metadata_error is not None:
            return metadata_error
        assert label is not None

        if not manifest_path.is_file() or not root_dir.is_dir():
            return ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: manifesto ou diretório raiz inexistente",
            )

        raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
        if not raw_lines:
            return ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=0,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: MANIFEST.sha256 vazio",
            )

        resolved_root = root_dir.resolve()
        local_creds_root = (resolved_root / "ops" / "local").resolve()
        seen_paths: set[str] = set()
        failed_entries: list[str] = []
        verified_files = 0

        for line in raw_lines:
            if "  " not in line:
                return ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=verified_files,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: linha malformada em MANIFEST.sha256",
                    failed_entries=(line,),
                )
            expected_digest, rel_name = line.split("  ", 1)
            if not _is_valid_sha256_hex(expected_digest) or not rel_name.strip():
                return ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=verified_files,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: digest SHA-256 inválido em MANIFEST.sha256",
                    failed_entries=(rel_name or line,),
                )
            if rel_name in seen_paths:
                return ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=verified_files,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: entrada duplicada em MANIFEST.sha256",
                    failed_entries=(rel_name,),
                )
            seen_paths.add(rel_name)

            target = (root_dir / rel_name).resolve()
            if not target.is_relative_to(resolved_root):
                return ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=verified_files,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: caminho do manifesto escapa do componente (path traversal)",
                    failed_entries=(rel_name,),
                )
            if target.is_relative_to(local_creds_root):
                return ManifestVerificationResult(
                    passed=False,
                    manifest_path=manifest_str,
                    verified_files=verified_files,
                    algorithm_label=label,
                    is_pqc=False,
                    reason="FAIL_CLOSED: credenciais locais em ops/local proibidas no manifesto",
                    failed_entries=(rel_name,),
                )

            if not target.is_file():
                failed_entries.append(rel_name)
                continue

            observed_digest = _file_sha256_hex(target)
            digest_check = verify_exact_digest(
                expected_digest.lower(),
                observed_digest.lower(),
                field_name=rel_name,
            )
            if not digest_check.passed:
                failed_entries.append(rel_name)
                continue

            verified_files += 1

        if failed_entries:
            return ManifestVerificationResult(
                passed=False,
                manifest_path=manifest_str,
                verified_files=verified_files,
                algorithm_label=label,
                is_pqc=False,
                reason="FAIL_CLOSED: divergência ou ausência de arquivo selado em MANIFEST.sha256 (TM-18)",
                failed_entries=tuple(failed_entries),
            )

        return ManifestVerificationResult(
            passed=True,
            manifest_path=manifest_str,
            verified_files=verified_files,
            algorithm_label=label,
            is_pqc=label.is_pqc,
            reason="manifest_verified",
        )


@dataclass(frozen=True)
class EvidenceArtifact:
    """Artefato reproduzível exigido para avançar um estágio na escada `SS-I19`/`SS-I20`."""

    artifact_id: str
    target_state: EvidenceState
    artifact_sha256: str
    reproducible: bool
    repro_command: str
    author_id: str
    verifier_id: str | None = None
    artifact_kind: ArtifactKind = ArtifactKind.MEASUREMENT
    assurance_status: AssuranceGateStatus | None = None


@dataclass(frozen=True)
class EvidenceTransitionRecord:
    """Registro imutável de transição ou rebaixamento automático na escada de evidência."""

    from_state: EvidenceState
    requested_state: EvidenceState
    resulting_state: EvidenceState
    accepted: bool
    demoted: bool
    reason: str
    artifact_id: str | None = None


class EvidenceLadder:
    """Máquina de estados estrita `SS-I19`/`SS-I20` com rebaixamento automático."""

    def __init__(
        self,
        *,
        claim_id: str,
        initial_state: EvidenceState = EvidenceState.SPECIFIED,
    ) -> None:
        self.claim_id = claim_id
        self._state: EvidenceState = initial_state
        self._artifacts: dict[EvidenceState, EvidenceArtifact] = {}
        self._history: list[EvidenceTransitionRecord] = []

    @property
    def state(self) -> EvidenceState:
        """Estado atual da alegação na escada de evidência."""
        return self._state

    @property
    def history(self) -> tuple[EvidenceTransitionRecord, ...]:
        """Histórico auditável de promoções e rebaixamentos."""
        return tuple(self._history)

    @property
    def artifacts(self) -> Mapping[EvidenceState, EvidenceArtifact]:
        """Artefatos reproduzíveis validados por estágio."""
        return dict(self._artifacts)

    def _demote(
        self,
        *,
        requested_state: EvidenceState,
        reason: str,
        artifact_id: str | None,
    ) -> EvidenceTransitionError:
        previous = self._state
        demoted_to = EvidenceState.SPECIFIED
        self._state = demoted_to
        self._artifacts.clear()
        self._history.append(
            EvidenceTransitionRecord(
                from_state=previous,
                requested_state=requested_state,
                resulting_state=demoted_to,
                accepted=False,
                demoted=True,
                reason=reason,
                artifact_id=artifact_id,
            )
        )
        return EvidenceTransitionError(
            (
                f"Transição inválida na escada de evidência ({previous.value} -> "
                f"{requested_state.value}): {reason}; estado rebaixado para {demoted_to.value}"
            ),
            current_state=previous,
            requested_state=requested_state,
            demoted_state=demoted_to,
            reason=reason,
        )

    def promote(
        self,
        target_state: EvidenceState,
        *,
        artifact: EvidenceArtifact | None,
    ) -> EvidenceState:
        """Avança exatamente um estágio mediante artefato reproduzível ou rebaixa fail-closed."""
        artifact_id = artifact.artifact_id if artifact is not None else None

        if not isinstance(target_state, EvidenceState) or not self._state.is_valid_next(
            target_state
        ):
            raise self._demote(
                requested_state=target_state,
                reason="skipped_or_non_monotonic_stage_transition",
                artifact_id=artifact_id,
            )

        if artifact is None:
            raise self._demote(
                requested_state=target_state,
                reason="missing_reproducible_artifact",
                artifact_id=None,
            )

        if artifact.target_state is not target_state:
            raise self._demote(
                requested_state=target_state,
                reason="artifact_target_state_mismatch",
                artifact_id=artifact_id,
            )

        if artifact.artifact_kind is ArtifactKind.FORECAST:
            raise self._demote(
                requested_state=target_state,
                reason="forecast_forbidden_as_evidence",
                artifact_id=artifact_id,
            )

        if (
            not artifact.reproducible
            or not isinstance(artifact.artifact_id, str)
            or not artifact.artifact_id.strip()
            or not _is_valid_sha256_hex(artifact.artifact_sha256)
            or not isinstance(artifact.repro_command, str)
            or not artifact.repro_command.strip()
            or not isinstance(artifact.author_id, str)
            or not artifact.author_id.strip()
        ):
            raise self._demote(
                requested_state=target_state,
                reason="artifact_not_reproducible_or_incomplete",
                artifact_id=artifact_id,
            )

        if target_state in {EvidenceState.VERIFIED, EvidenceState.INDEPENDENTLY_REPRODUCED}:
            if (
                not isinstance(artifact.verifier_id, str)
                or not artifact.verifier_id.strip()
                or artifact.verifier_id.strip() == artifact.author_id.strip()
            ):
                raise self._demote(
                    requested_state=target_state,
                    reason="independent_verifier_required",
                    artifact_id=artifact_id,
                )

        if (
            target_state is EvidenceState.INDEPENDENTLY_REPRODUCED
            and artifact.assurance_status is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
        ):
            raise self._demote(
                requested_state=target_state,
                reason="independent_assurance_scope_verification_required",
                artifact_id=artifact_id,
            )

        previous = self._state
        self._state = target_state
        self._artifacts[target_state] = artifact
        self._history.append(
            EvidenceTransitionRecord(
                from_state=previous,
                requested_state=target_state,
                resulting_state=target_state,
                accepted=True,
                demoted=False,
                reason="stage_promoted",
                artifact_id=artifact.artifact_id,
            )
        )
        return self._state


@dataclass(frozen=True)
class M7GovernanceVerdict:
    """Veredito consolidado fail-closed do módulo M7 (Governança & Evidência)."""

    passed: bool
    assurance_status: AssuranceGateStatus
    evidence_state: EvidenceState
    taint_results: tuple[TaintGuardResult, ...]
    manifest_result: ManifestVerificationResult
    reasons: tuple[str, ...] = ()
    schema_version: str = SOFTSPACE2_M7_SCHEMA_VERSION


class M7GovernanceGate:
    """Portão fail-closed consolidado de M7 cobrindo `SS-I17`–`SS-I20` e `TM-16`–`TM-20`."""

    def __init__(
        self,
        *,
        taint_guard: RetrievedMemoryTaintGuard,
        manifest_check: TamperEvidentManifestCheck | None = None,
    ) -> None:
        self._taint_guard = taint_guard
        self._manifest_check = manifest_check or TamperEvidentManifestCheck()

    def evaluate(
        self,
        *,
        ladder: EvidenceLadder,
        required_state: EvidenceState,
        retrieved_memories: Sequence[RetrievedMemoryRecord],
        manifest_path: Path,
        root_dir: Path,
        signature_metadata: ManifestSignatureMetadata | None,
    ) -> M7GovernanceVerdict:
        """Executa todas as verificações `SS-I17`–`SS-I20` em modo fail-closed."""
        reasons: list[str] = []
        security_failure = False

        taint_results = tuple(self._taint_guard.evaluate(record) for record in retrieved_memories)
        for taint_res in taint_results:
            if not taint_res.allowed:
                security_failure = True
                reasons.append(f"ss_i17_taint_blocked:{taint_res.memory_id}:{taint_res.reason}")

        manifest_result = self._manifest_check.verify(
            manifest_path=manifest_path,
            root_dir=root_dir,
            signature_metadata=signature_metadata,
        )
        if not manifest_result.passed:
            security_failure = True
            reasons.append(f"ss_i18_manifest_failed:{manifest_result.reason}")

        # Verifica continuidade de artefatos reproduzíveis até o estado atual da escada.
        expected_stages = _EVIDENCE_STATE_ORDER[1 : ladder.state.rank + 1]
        missing_stage_artifacts = [
            stage.value for stage in expected_stages if stage not in ladder.artifacts
        ]
        if missing_stage_artifacts:
            security_failure = True
            reasons.append("ss_i19_missing_stage_artifacts:" + ",".join(missing_stage_artifacts))

        if ladder.state.rank < required_state.rank:
            reasons.append(
                f"ss_i19_insufficient_evidence_state:{ladder.state.value}<{required_state.value}"
            )

        if not reasons:
            return M7GovernanceVerdict(
                passed=True,
                assurance_status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
                evidence_state=ladder.state,
                taint_results=taint_results,
                manifest_result=manifest_result,
                reasons=(),
            )

        status = (
            AssuranceGateStatus.FAILED if security_failure else AssuranceGateStatus.NOT_DEMONSTRATED
        )
        return M7GovernanceVerdict(
            passed=False,
            assurance_status=status,
            evidence_state=ladder.state,
            taint_results=taint_results,
            manifest_result=manifest_result,
            reasons=tuple(reasons),
        )
