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

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import ArtifactKind, ExperimentContractError
from arkhe_runtime.independent_assurance import AssuranceGateStatus

SOFTSPACE2_M7_SCHEMA_VERSION = "arkhe.softspace2.m7-governance.v1"

#: Nome canônico do campo JSON que transporta `TaintLevel` (`arkhe-event-bus`, PR #797).
TAINT_LEVEL_FIELD = "taint_level"

#: Regra canônica emitida em falhas fechadas de classificador (`arkhe-prompt-detector`, PR #796).
RULE_OUTPUT_CLASSIFIER_ERROR = "output_classifier_error"

#: Limite máximo de contexto FIPS 204 em `arkhe-pqc-core` (`MAX_FIPS204_CONTEXT_LEN`).
MAX_FIPS204_CONTEXT_LEN = 255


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
        raise NotImplementedError("Implementação pendente para o Commit 2.")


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

    def verify(
        self,
        *,
        manifest_path: Path,
        root_dir: Path,
        signature_metadata: ManifestSignatureMetadata | None,
    ) -> ManifestVerificationResult:
        """Valida integridade SHA-256 (`ADR-021`) e rótulo criptográfico explícito."""
        raise NotImplementedError("Implementação pendente para o Commit 2.")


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

    def promote(
        self,
        target_state: EvidenceState,
        *,
        artifact: EvidenceArtifact | None,
    ) -> EvidenceState:
        """Avança exatamente um estágio mediante artefato reproduzível ou rebaixa fail-closed."""
        raise NotImplementedError("Implementação pendente para o Commit 2.")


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
        raise NotImplementedError("Implementação pendente para o Commit 2.")
